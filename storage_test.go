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

type failingSetCache struct {
	*memoryCache
	failSet bool
}

func (c *failingSetCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if c.failSet {
		return errors.New("cache backend write refused")
	}
	return c.memoryCache.Set(ctx, key, value, ttl)
}

func TestStorageSecurityHardening(t *testing.T) {
	const (
		validPSL  = "// ===BEGIN ICANN DOMAINS===\ncom\nio\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n"
		altPSL    = "// ===BEGIN ICANN DOMAINS===\ncom\nio\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ncorp.io\n// ===END PRIVATE DOMAINS===\n"
		truncPSL  = "// ===BEGIN ICANN DOMAINS===\ncom\nio\n// ===END ICANN DOMAINS===\n"
		validIANA = "# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\nCOM\nIO\n"
		emptyIANA = "# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\n"
	)

	var (
		pslBody  atomic.Value
		ianaBody atomic.Value
		hits     atomic.Int32
		gate     = make(chan struct{})
		waitGate atomic.Bool
	)
	pslBody.Store(validPSL)
	ianaBody.Store(validIANA)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if waitGate.Load() {
			<-gate
		}
		switch r.URL.Path {
		case "/Policy/A":
			_, _ = w.Write([]byte(pslBody.Load().(string)))
		case "/policy/a":
			_, _ = w.Write([]byte(altPSL))
		case "/tlds.txt":
			_, _ = w.Write([]byte(ianaBody.Load().(string)))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	cache := &failingSetCache{memoryCache: newMemoryCache()}
	hmacKey := []byte("super-secret-cache-auth-key-32b!")

	// 1. Default StorageFactory (without WithClientRequirePrivateSection) enforces complete PSL snapshots.
	defaultFactory := domainparser.NewStorageFactory(
		cache,
		domainparser.WithAllowHTTP(true),
		domainparser.WithCacheHMACKey(hmacKey),
	)
	pslStore := defaultFactory.CreatePublicSuffixListStorage("pdp:", time.Hour)
	tldStore := defaultFactory.CreateTopLevelDomainListStorage("iana:", time.Hour)

	// Seed valid PSL and IANA snapshots into authenticated cache.
	r1, err := pslStore.Get(ctx, srv.URL+"/Policy/A?v=1")
	if err != nil || !r1.Resolve("tenant.github.io").Suffix().IsPrivate() {
		t.Fatalf("initial PSL load failed: (%+v, %v)", r1, err)
	}
	t1, err := tldStore.Get(ctx, srv.URL+"/tlds.txt")
	if err != nil || t1.Count() != 2 {
		t.Fatalf("initial IANA load failed: (%+v, %v)", t1, err)
	}

	// Verify expired HMAC-sealed cache entries are rejected after TTL even if backend still serves them.
	shortTTLStore := defaultFactory.CreatePublicSuffixListStorage("short:", 20*time.Millisecond)
	if _, err := shortTTLStore.Get(ctx, srv.URL+"/Policy/A?v=1"); err != nil {
		t.Fatalf("shortTTLStore.Get failed: %v", err)
	}
	beforeExpiry := hits.Load()
	time.Sleep(35 * time.Millisecond)
	if _, err := shortTTLStore.Get(ctx, srv.URL+"/Policy/A?v=1"); err != nil {
		t.Fatalf("shortTTLStore.Get after TTL expiry failed: %v", err)
	}
	if hits.Load() <= beforeExpiry {
		t.Fatalf("expected stale HMAC cache entry past TTL to be rejected and refetched")
	}

	// 2. Case-sensitive URI paths do not collide in cache.
	rAlt, err := pslStore.Get(ctx, srv.URL+"/policy/a?v=1")
	if err != nil || !rAlt.Resolve("tenant.corp.io").Suffix().IsPrivate() {
		t.Fatalf("case-distinct URI collided in cache: (%+v, %v)", rAlt, err)
	}
	if rAlt.Resolve("tenant.github.io").Suffix().IsPrivate() {
		t.Fatal("case-distinct URI returned other policy's private suffix")
	}

	// 3. HTML, empty, and truncated (missing PRIVATE) PSL responses are rejected and preserve cached snapshot.
	for _, bad := range []string{"<html>ok</html>", "", truncPSL} {
		pslBody.Store(bad)
		if _, err := pslStore.Refresh(ctx, srv.URL+"/Policy/A?v=1"); !errors.Is(err, domainparser.ErrUnableToLoadPublicSuffixList) {
			t.Fatalf("expected ErrUnableToLoadPublicSuffixList for %q, got %v", bad, err)
		}
	}
	// Cached valid snapshot is still intact!
	pslBody.Store(validPSL)
	stillGood, err := pslStore.Get(ctx, srv.URL+"/Policy/A?v=1")
	if err != nil || !stillGood.Resolve("tenant.github.io").Suffix().IsPrivate() {
		t.Fatalf("failed refresh corrupted cached valid PSL: (%+v, %v)", stillGood, err)
	}

	// 4. Empty-record IANA response is rejected and preserves cached valid TLD list.
	ianaBody.Store(emptyIANA)
	if _, err := tldStore.Refresh(ctx, srv.URL+"/tlds.txt"); !errors.Is(err, domainparser.ErrUnableToLoadTopLevelDomainList) {
		t.Fatalf("expected ErrUnableToLoadTopLevelDomainList for empty IANA list, got %v", err)
	}
	ianaBody.Store(validIANA)
	if stillTLDs, err := tldStore.Get(ctx, srv.URL+"/tlds.txt"); err != nil || stillTLDs.Count() != 2 {
		t.Fatalf("failed IANA refresh corrupted cached list: (%+v, %v)", stillTLDs, err)
	}

	// 5. Tampered cache bytes (valid PSL grammar but forged MAC) are rejected and refetched.
	beforeTamper := hits.Load()
	cache.mu.Lock()
	for k := range cache.data {
		cache.data[k] = []byte(altPSL) // missing/invalid HMAC envelope
	}
	cache.mu.Unlock()
	refetched, err := pslStore.Get(ctx, srv.URL+"/Policy/A?v=1")
	if err != nil || !refetched.Resolve("tenant.github.io").Suffix().IsPrivate() {
		t.Fatalf("tampered cache entry was not rejected/refetched: (%+v, %v)", refetched, err)
	}
	if hits.Load() <= beforeTamper {
		t.Fatalf("expected HTTP refetch after HMAC tamper, hits stayed at %d", hits.Load())
	}

	// 6. Refresh surfaces cache write errors instead of swallowing them.
	cache.failSet = true
	if _, err := pslStore.Refresh(ctx, srv.URL+"/Policy/A?v=1"); err == nil {
		t.Fatal("expected Refresh to return error when cache.Set fails")
	}
	cache.failSet = false

	// 7. Concurrent cache misses for the same URI coalesce into a single HTTP request.
	if err := pslStore.Delete(ctx, srv.URL+"/Policy/A?v=1"); err != nil {
		t.Fatal(err)
	}
	beforeCoalesce := hits.Load()
	waitGate.Store(true)
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := pslStore.Get(ctx, srv.URL+"/Policy/A?v=1")
			errs <- err
		}()
	}
	time.Sleep(25 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("coalesced Get error: %v", err)
		}
	}
	if gotHits := hits.Load() - beforeCoalesce; gotHits != 1 {
		t.Fatalf("expected 1 coalesced HTTP request, got %d", gotHits)
	}
}
