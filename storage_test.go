package domainparser_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

type memoryCache struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMemoryCache() *memoryCache {
	return &memoryCache{data: make(map[string][]byte)}
}

func (c *memoryCache) Get(_ context.Context, key string) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.data[key]
	if !ok {
		return nil, false, nil
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, true, nil
}

func (c *memoryCache) Set(_ context.Context, key string, value []byte, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]byte, len(value))
	copy(cp, value)
	c.data[key] = cp
	return nil
}

func (c *memoryCache) Delete(_ context.Context, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, key)
	return nil
}

func TestRulesStorageFetchCacheAndPurgeCorrupt(t *testing.T) {
	const samplePSL = "// ===BEGIN ICANN DOMAINS===\ncom\nco.uk\nio\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n"

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(samplePSL))
	}))
	defer srv.Close()

	cache := newMemoryCache()
	factory := domainparser.NewStorageFactory(cache, domainparser.WithAllowHTTP(true))
	storage := factory.CreatePublicSuffixListStorage("pdp:", time.Hour)

	ctx := context.Background()
	rules, err := storage.Get(ctx, srv.URL+"/psl.dat")
	if err != nil {
		t.Fatalf("first Get failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
	if rules.Resolve("app.github.io").Suffix().String() != "github.io" {
		t.Fatal("unexpected resolved suffix from fetched rules")
	}

	// Second call hits cache without HTTP.
	if _, err := storage.Get(ctx, srv.URL+"/psl.dat"); err != nil {
		t.Fatalf("cached Get failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits after cached Get = %d, want 1", hits.Load())
	}

	// Corrupt cache entry is purged and refetched automatically.
	cache.mu.Lock()
	for k := range cache.data {
		cache.data[k] = []byte("// ===BEGIN ICANN DOMAINS===\na⒈com\n// ===END ICANN DOMAINS===\n")
	}
	cache.mu.Unlock()

	if _, err := storage.Get(ctx, srv.URL+"/psl.dat"); err != nil {
		t.Fatalf("Get after corrupt cache failed: %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("hits after corrupt cache = %d, want 2", hits.Load())
	}

	// Delete forces next Get to refetch.
	if err := storage.Delete(ctx, srv.URL+"/psl.dat"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := storage.Get(ctx, srv.URL+"/psl.dat"); err != nil {
		t.Fatalf("Get after Delete failed: %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("hits after Delete = %d, want 3", hits.Load())
	}
}

func TestTopLevelDomainsStorageAndSecurityChecks(t *testing.T) {
	const sampleIANA = "# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\nCOM\nORG\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tlds.txt":
			_, _ = w.Write([]byte(sampleIANA))
		case "/large":
			_, _ = w.Write([]byte(strings.Repeat("A", 2048)))
		case "/error":
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()

	ctx := context.Background()

	// Plain HTTP refused by default.
	strictClient := domainparser.NewTopLevelDomainsClient()
	if _, err := strictClient.Get(ctx, srv.URL+"/tlds.txt"); !errors.Is(err, domainparser.ErrInvalidURI) {
		t.Fatalf("expected ErrInvalidURI for plain HTTP by default, got %v", err)
	}

	cache := newMemoryCache()
	factory := domainparser.NewStorageFactory(
		cache,
		domainparser.WithAllowHTTP(true),
		domainparser.WithClientMaxBytes(512),
	)
	storage := factory.CreateTopLevelDomainListStorage("iana:", time.Hour)

	tlds, err := storage.Get(ctx, srv.URL+"/tlds.txt")
	if err != nil {
		t.Fatalf("Get tlds failed: %v", err)
	}
	if !tlds.Contains("com") || tlds.Version() != "2026121500" {
		t.Fatalf("unexpected TLD list: ver=%q count=%d", tlds.Version(), tlds.Count())
	}

	// Oversized response rejected.
	if _, err := storage.Get(ctx, srv.URL+"/large"); !errors.Is(err, domainparser.ErrListTooLarge) {
		t.Fatalf("expected ErrListTooLarge, got %v", err)
	}

	// Non-2xx status rejected.
	if _, err := storage.Get(ctx, srv.URL+"/error"); !errors.Is(err, domainparser.ErrUnexpectedStatusCode) {
		t.Fatalf("expected ErrUnexpectedStatusCode, got %v", err)
	}
}
