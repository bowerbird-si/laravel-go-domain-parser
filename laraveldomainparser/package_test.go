package laraveldomainparser_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
}
