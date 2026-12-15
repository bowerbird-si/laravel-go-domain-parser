package laraveldomainparser_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
	"github.com/bowerbird-si/laravel-go-domain-parser/laraveldomainparser"
)

// TestCookbookRecipes compiles and asserts the behaviour documented in docs/cookbook.md.
func TestCookbookRecipes(t *testing.T) {
	// Recipe 1: Scope session cookies safely.
	rules, err := domainparser.BundledRules()
	if err != nil {
		t.Fatal(err)
	}
	errUnsafe := errors.New("host cannot carry a scoped cookie")
	cookieDomain := func(host string) (string, error) {
		resolved, err := rules.GetCookieDomain(host)
		if err != nil || !resolved.Suffix().IsKnown() {
			return "", errUnsafe
		}
		ascii, err := resolved.RegistrableDomain().ToASCII()
		if err != nil || ascii.IsNull() {
			return "", errUnsafe
		}
		return ascii.String(), nil
	}

	if got, err := cookieDomain("shop.example.co.uk"); err != nil || got != "example.co.uk" {
		t.Fatalf("cookieDomain(shop.example.co.uk) = (%q, %v)", got, err)
	}
	if got, err := cookieDomain("tenant.github.io"); err != nil || got != "tenant.github.io" {
		t.Fatalf("cookieDomain(tenant.github.io) = (%q, %v)", got, err)
	}
	for _, unsafe := range []string{"co.uk", "github.io", "com.", "192.168.1.1", "example.faketld"} {
		if got, err := cookieDomain(unsafe); err == nil {
			t.Errorf("cookieDomain(%q) unexpectedly returned %q", unsafe, got)
		}
	}

	// Recipe 2 & 3: Laravel app registration, validation, and Refresh.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/psl.dat":
			_, _ = w.Write([]byte(testPSL))
		case "/tlds.txt":
			_, _ = w.Write([]byte(testIANA))
		}
	}))
	defer srv.Close()

	app, _, err := buildApp(t, nil, func(cfg *laraveldomainparser.Config) {
		cfg.AllowHTTP = true
		cfg.PublicSuffixListURI = srv.URL + "/psl.dat"
		cfg.TopLevelDomainListURI = srv.URL + "/tlds.txt"
		cfg.CacheTTL = 24 * time.Hour
		cfg.RefreshInterval = time.Hour
		cfg.UseBundledFallback = true
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := app.Context(context.Background())
	if err := laraveldomainparser.From(ctx).Refresh(ctx); err != nil {
		t.Fatalf("Refresh failed: %v", err)
	}
	if err := validateHost(t, ctx, "tenant.github.io", laraveldomainparser.ValidDomain{}.KnownSuffix()); err != nil {
		t.Fatalf("KnownSuffix validation failed: %v", err)
	}

	// Recipe 4: Standalone IDNA + IANA inspection.
	d, err := domainparser.DomainFromIDNA2008("faß.de")
	if err != nil {
		t.Fatal(err)
	}
	ascii, err := d.ToASCII()
	if err != nil || ascii.String() != "xn--fa-hia.de" {
		t.Fatalf("ToASCII(faß.de) = (%q, %v)", ascii.String(), err)
	}
	tlds, err := domainparser.BundledTopLevelDomains()
	if err != nil {
		t.Fatal(err)
	}
	iana, err := tlds.GetIANADomainFor(d)
	if err != nil || !iana.Suffix().IsIANA() || iana.Suffix().String() != "de" {
		t.Fatalf("GetIANADomainFor(faß.de) = (%+v, %v)", iana, err)
	}
}
