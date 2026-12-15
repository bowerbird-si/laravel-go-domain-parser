package laraveldomainparser_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/laraveltest"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
	"github.com/bowerbird-si/laravel-go-domain-parser/laraveldomainparser"
)

const (
	testPSL  = "// ===BEGIN ICANN DOMAINS===\ncom\nuk\nco.uk\nio\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n"
	testIANA = "# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\nCOM\nIO\nUK\n"
)

func buildApp(t testing.TB, vars map[string]string, configure ...func(*laraveldomainparser.Config)) (*laravel.App, string, error) {
	t.Helper()
	base := t.TempDir()
	cfg := laraveltest.Config()
	cfg.App.BasePath = base
	app, err := laravel.New(laravel.Options{
		Config:   cfg,
		Env:      config.NewEnv(vars),
		Packages: []laravel.Package{laraveldomainparser.New(configure...)},
	})
	if err == nil {
		t.Cleanup(func() { app.Close() })
	}
	return app, base, err
}

func runCommand(t *testing.T, app *laravel.App, args ...string) (string, int) {
	t.Helper()
	var out strings.Builder
	err := app.Call(app.Context(context.Background()), console.New(nil, &out, &out), args...)
	if err == nil {
		return out.String(), 0
	}
	var exit *console.ExitError
	if errors.As(err, &exit) {
		return out.String(), exit.Code
	}
	return out.String(), -1
}

func TestPackageRegistrationCacheAndRefreshCommand(t *testing.T) {
	var pslHits, tldHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/psl.dat":
			pslHits.Add(1)
			_, _ = w.Write([]byte(testPSL))
		case "/tlds.txt":
			tldHits.Add(1)
			_, _ = w.Write([]byte(testIANA))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	app, _, err := buildApp(t, map[string]string{
		"DOMAIN_PARSER_CACHE_TTL":    "2h",
		"DOMAIN_PARSER_CACHE_PREFIX": "pdp_test:",
		"DOMAIN_PARSER_HTTP_TIMEOUT": "5s",
	}, func(cfg *laraveldomainparser.Config) {
		cfg.AllowHTTP = true
		cfg.PublicSuffixListURI = srv.URL + "/psl.dat"
		cfg.TopLevelDomainListURI = srv.URL + "/tlds.txt"
		cfg.UseBundledFallback = false
	})
	if err != nil {
		t.Fatalf("laravel.New failed: %v", err)
	}

	ctx := app.Context(context.Background())
	cfg := laraveldomainparser.ConfigFrom(ctx)
	if cfg.CacheTTL != 2*time.Hour || cfg.CachePrefix != "pdp_test:" || cfg.HTTPTimeout != 5*time.Second {
		t.Fatalf("unexpected env config: %+v", cfg)
	}

	svc := laraveldomainparser.From(ctx)
	res, err := svc.GetPrivateDomain(ctx, "docs.github.io")
	if err != nil || res.Suffix().String() != "github.io" {
		t.Fatalf("GetPrivateDomain = (%+v, %v)", res, err)
	}
	iana, err := svc.GetIANADomain(ctx, "example.com")
	if err != nil || !iana.Suffix().IsIANA() || iana.Suffix().String() != "com" {
		t.Fatalf("GetIANADomain = (%+v, %v)", iana, err)
	}
	if pslHits.Load() != 1 || tldHits.Load() != 1 {
		t.Fatalf("hits after first load: psl=%d tld=%d", pslHits.Load(), tldHits.Load())
	}

	// Second call is served from memory/cache without additional HTTP requests.
	if _, err := svc.Resolve(ctx, "www.example.co.uk"); err != nil {
		t.Fatalf("second Resolve failed: %v", err)
	}
	if pslHits.Load() != 1 {
		t.Fatalf("expected 1 PSL HTTP hit, got %d", pslHits.Load())
	}

	// Console command forces a fresh reload of both lists.
	output, code := runCommand(t, app, "domain-parser:refresh")
	if code != 0 {
		t.Fatalf("domain-parser:refresh exited %d: %s", code, output)
	}
	if pslHits.Load() != 2 || tldHits.Load() != 2 {
		t.Fatalf("hits after refresh command: psl=%d tld=%d", pslHits.Load(), tldHits.Load())
	}

	// Forget clears cache and in-memory state.
	if err := svc.Forget(ctx); err != nil {
		t.Fatalf("Forget failed: %v", err)
	}
	if _, err := svc.Rules(ctx); err != nil {
		t.Fatalf("Rules after Forget failed: %v", err)
	}
	if pslHits.Load() != 3 {
		t.Fatalf("expected 3 PSL HTTP hits after Forget, got %d", pslHits.Load())
	}
}

func TestPackageLocalFileAndBundledFallback(t *testing.T) {
	app, base, err := buildApp(t, nil, func(cfg *laraveldomainparser.Config) {
		cfg.PublicSuffixListPath = "custom/psl.dat"
		cfg.TopLevelDomainListPath = "custom/tlds.txt"
		cfg.UseBundledFallback = false
	})
	if err != nil {
		t.Fatalf("laravel.New failed: %v", err)
	}

	// Relative paths resolve against App.BasePath when loaded via env; test explicit absolute file path.
	_ = app
	dir := filepath.Join(base, "custom")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	pslFile := filepath.Join(dir, "psl.dat")
	tldFile := filepath.Join(dir, "tlds.txt")
	if err := os.WriteFile(pslFile, []byte(testPSL), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tldFile, []byte(testIANA), 0o600); err != nil {
		t.Fatal(err)
	}

	app2, _, err := buildApp(t, map[string]string{
		"DOMAIN_PARSER_PSL_PATH":         pslFile,
		"DOMAIN_PARSER_TLD_PATH":         tldFile,
		"DOMAIN_PARSER_BUNDLED_FALLBACK": "false",
	})
	if err != nil {
		t.Fatalf("app2 failed: %v", err)
	}
	ctx := app2.Context(context.Background())
	res, err := laraveldomainparser.From(ctx).GetICANNDomain(ctx, "www.example.co.uk")
	if err != nil || res.Suffix().String() != "co.uk" {
		t.Fatalf("local file PSL resolution = (%+v, %v)", res, err)
	}

	// Bundled fallback works when remote fails and UseBundledFallback is true.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()

	app3, _, err := buildApp(t, nil, func(cfg *laraveldomainparser.Config) {
		cfg.AllowHTTP = true
		cfg.PublicSuffixListURI = badSrv.URL + "/psl.dat"
		cfg.TopLevelDomainListURI = badSrv.URL + "/tlds.txt"
		cfg.UseBundledFallback = true
	})
	if err != nil {
		t.Fatalf("app3 failed: %v", err)
	}
	ctx3 := app3.Context(context.Background())
	res3, err := laraveldomainparser.From(ctx3).GetICANNDomain(ctx3, "www.pref.okinawa.jp")
	if err != nil || res3.Suffix().String() != "okinawa.jp" {
		t.Fatalf("bundled fallback resolution = (%+v, %v)", res3, err)
	}
}

func TestPackageInvalidConfigFailsBoot(t *testing.T) {
	if _, _, err := buildApp(t, map[string]string{
		"DOMAIN_PARSER_PSL_URI": "http://insecure.example.com/psl.dat",
	}); err == nil {
		t.Fatal("expected plain HTTP URI from env to fail boot")
	}

	if _, _, err := buildApp(t, map[string]string{
		"DOMAIN_PARSER_CACHE_TTL": "-5s",
	}); err == nil {
		t.Fatal("expected negative CacheTTL to fail boot")
	}

	if _, _, err := buildApp(t, nil, func(cfg *laraveldomainparser.Config) {
		cfg.MaxListBytes = domainparser.MaxAllowedListBytes + 1
	}); err == nil {
		t.Fatal("expected oversized MaxListBytes to fail boot")
	}

	// Startup configuration errors redact embedded credentials and query tokens.
	_, _, err := buildApp(t, map[string]string{
		"DOMAIN_PARSER_PSL_URI": "http://user:bootsecret@insecure.example.com/psl.dat?token=querysecret#frag",
	})
	if err == nil {
		t.Fatal("expected plain HTTP URI with credentials to fail boot")
	}
	if strings.Contains(err.Error(), "bootsecret") || strings.Contains(err.Error(), "querysecret") || strings.Contains(err.Error(), "frag") {
		t.Fatalf("boot error leaked URI credentials: %v", err)
	}
}

type sharedMemoryCache struct {
	mu      sync.Mutex
	data    map[string][]byte
	failSet bool
}

func newSharedMemoryCache() *sharedMemoryCache {
	return &sharedMemoryCache{data: make(map[string][]byte)}
}

func (c *sharedMemoryCache) Get(_ context.Context, key string) ([]byte, bool, error) {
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

func (c *sharedMemoryCache) Set(_ context.Context, key string, value []byte, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failSet {
		return errors.New("shared cache write failed")
	}
	cp := make([]byte, len(value))
	copy(cp, value)
	c.data[key] = cp
	return nil
}

func (c *sharedMemoryCache) Delete(_ context.Context, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, key)
	return nil
}

func TestServicePreservesLastKnownGoodAndFailsClosedOnLocalOverride(t *testing.T) {
	const customPSL = "// ===BEGIN ICANN DOMAINS===\ncom\nio\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ncustom-tenant.io\n// ===END PRIVATE DOMAINS===\n"

	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/psl.dat" {
			_, _ = w.Write([]byte(customPSL))
			return
		}
		_, _ = w.Write([]byte(testIANA))
	}))
	defer srv.Close()

	// Disable cache so expiry forces a live reload attempt.
	svc, err := laraveldomainparser.NewService(laraveldomainparser.Config{
		PublicSuffixListURI:   srv.URL + "/psl.dat",
		TopLevelDomainListURI: srv.URL + "/tlds.txt",
		UseBundledFallback:    true,
		RequireCompletePSL:    true,
		CacheEnabled:          false,
		CacheTTL:              time.Hour,
		RefreshInterval:       15 * time.Millisecond,
		HTTPTimeout:           5 * time.Second,
		MaxListBytes:          domainparser.DefaultMaxListBytes,
		AllowHTTP:             true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	res, err := svc.GetCookieDomain(ctx, "app.custom-tenant.io")
	if err != nil || !res.Suffix().IsPrivate() || res.Suffix().String() != "custom-tenant.io" {
		t.Fatalf("initial custom PSL resolution = (%+v, %v)", res, err)
	}

	// Simulate remote outage after RefreshInterval expires: service MUST preserve the
	// last-known-good custom policy rather than rolling back to the bundled PSL.
	down.Store(true)
	time.Sleep(25 * time.Millisecond)

	resDuringOutage, err := svc.GetCookieDomain(ctx, "app.custom-tenant.io")
	if err != nil || !resDuringOutage.Suffix().IsPrivate() || resDuringOutage.Suffix().String() != "custom-tenant.io" {
		t.Fatalf("outage rolled back custom policy: (%+v, %v)", resDuringOutage, err)
	}

	// Explicit missing local path fails closed by default even when UseBundledFallback is true.
	missingLocal, err := laraveldomainparser.NewService(laraveldomainparser.Config{
		PublicSuffixListPath:   filepath.Join(t.TempDir(), "missing.dat"),
		TopLevelDomainListPath: filepath.Join(t.TempDir(), "missing.txt"),
		UseBundledFallback:     true,
		RequireCompletePSL:     true,
		CacheTTL:               time.Hour,
		HTTPTimeout:            5 * time.Second,
		MaxListBytes:           domainparser.DefaultMaxListBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := missingLocal.Rules(ctx); err == nil {
		t.Fatal("expected missing explicit local PSL path to fail closed by default")
	}

	// Opt-in UseBundledFallbackForLocalPath allows cold-start fallback for local overrides.
	optInLocal, err := laraveldomainparser.NewService(laraveldomainparser.Config{
		PublicSuffixListPath:           filepath.Join(t.TempDir(), "missing.dat"),
		TopLevelDomainListPath:         filepath.Join(t.TempDir(), "missing.txt"),
		UseBundledFallback:             true,
		UseBundledFallbackForLocalPath: true,
		RequireCompletePSL:             true,
		CacheTTL:                       time.Hour,
		HTTPTimeout:                    5 * time.Second,
		MaxListBytes:                   domainparser.DefaultMaxListBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := optInLocal.Rules(ctx); err != nil {
		t.Fatalf("expected UseBundledFallbackForLocalPath=true to fall back to bundled rules: %v", err)
	}
}

func TestTwoServicesSharedCachePropagationAndWriteErrors(t *testing.T) {
	const (
		pslV1 = "// ===BEGIN ICANN DOMAINS===\ncom\nio\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nv1.io\n// ===END PRIVATE DOMAINS===\n"
		pslV2 = "// ===BEGIN ICANN DOMAINS===\ncom\nio\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nv1.io\nv2.io\n// ===END PRIVATE DOMAINS===\n"
	)

	var currentPSL atomic.Value
	currentPSL.Store(pslV1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/psl.dat" {
			_, _ = w.Write([]byte(currentPSL.Load().(string)))
			return
		}
		_, _ = w.Write([]byte(testIANA))
	}))
	defer srv.Close()

	sharedCache := newSharedMemoryCache()
	hmacKey := []byte("worker-shared-hmac-secret-key!!!")

	mkCfg := func(refreshInterval time.Duration) laraveldomainparser.Config {
		return laraveldomainparser.Config{
			PublicSuffixListURI:   srv.URL + "/psl.dat",
			TopLevelDomainListURI: srv.URL + "/tlds.txt",
			UseBundledFallback:    false,
			RequireCompletePSL:    true,
			CacheEnabled:          true,
			CachePrefix:           "shared:",
			CacheHMACKey:          hmacKey,
			CacheTTL:              time.Hour,
			RefreshInterval:       refreshInterval,
			HTTPTimeout:           5 * time.Second,
			MaxListBytes:          domainparser.DefaultMaxListBytes,
			Cache:                 sharedCache,
			AllowHTTP:             true,
		}
	}

	refresher, err := laraveldomainparser.NewService(mkCfg(0))
	if err != nil {
		t.Fatal(err)
	}
	worker, err := laraveldomainparser.NewService(mkCfg(15 * time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := refresher.Refresh(ctx); err != nil {
		t.Fatalf("initial refresher.Refresh failed: %v", err)
	}

	// Worker reads v1 from shared cache.
	r1, err := worker.GetCookieDomain(ctx, "app.v2.io")
	if err != nil || r1.Suffix().String() != "io" {
		t.Fatalf("worker before v2 refresh = (%+v, %v)", r1, err)
	}

	// Refresher publishes v2 to shared cache; worker picks up v2 after RefreshInterval.
	currentPSL.Store(pslV2)
	if err := refresher.Refresh(ctx); err != nil {
		t.Fatalf("v2 refresher.Refresh failed: %v", err)
	}
	time.Sleep(25 * time.Millisecond)

	r2, err := worker.GetCookieDomain(ctx, "app.v2.io")
	if err != nil || !r2.Suffix().IsPrivate() || r2.Suffix().String() != "v2.io" {
		t.Fatalf("worker did not pick up v2 from shared cache: (%+v, %v)", r2, err)
	}

	// Cache write failures during Refresh are surfaced (never silently swallowed).
	sharedCache.failSet = true
	if err := refresher.Refresh(ctx); err == nil {
		t.Fatal("expected Refresh to return error when shared cache Set fails")
	}
}
