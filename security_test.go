package domainparser_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

// TestSecurityHostBoundsAndIsolation verifies security invariants required for
// cookie scoping and multi-tenant isolation.
func TestSecurityHostBoundsAndIsolation(t *testing.T) {
	rules, err := domainparser.BundledRules()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Oversized raw inputs and DNS length violations are always rejected.
	oversized := []string{
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 127) + "com",
		strings.Repeat("abcdefghij.", 24) + "com", // > 253 bytes
		strings.Repeat("a", domainparser.MaxRawInputBytes+1),
	}
	for _, host := range oversized {
		if _, err := domainparser.DomainFromIDNA2008(host); !errors.Is(err, domainparser.ErrSyntax) {
			t.Errorf("oversized host (len=%d) expected ErrSyntax, got %v", len(host), err)
		}
		res := rules.Resolve(host)
		if !res.RegistrableDomain().IsNull() || !res.Suffix().IsNull() {
			t.Errorf("oversized host (len=%d) must not resolve, got reg=%q", len(host), res.RegistrableDomain().String())
		}
	}

	// 2. Malformed, control-char, invalid UTF-8, percent-smuggled, non-STD3,
	//    invalid ACE Punycode, and BiDi/CONTEXTJ/mixed-script inputs must never resolve.
	hostile := []string{
		"evil.com\x00.example.com",
		"evil.com%00.example.com",
		"evil.com%2eexample.com",
		"evil.com%2fexample.com",
		"evil.com%20example.com",
		"evil.com%3fexample.com",
		"evil.com%23example.com",
		"evil.com%40example.com",
		"a!b.example.com",
		"a;b.example.com",
		"a$b.example.com",
		"-leading.example.com",
		"trailing-.example.com",
		"evil\x7f.example.com",
		"evil\r\n.example.com",
		"evil\t.example.com",
		"bad\xff\xfe.example.com",
		"%ff%fe.example.com",
		"a⒈com",
		"％００.com",
		"foo\u200dbar.com",         // disallowed ZWJ CONTEXTJ
		"\u05d0a.com",              // mixed RTL+LTR BiDi violation
		"p\u0430ypal.com",          // mixed Latin + Cyrillic homograph (Cyrillic 'а')
		"xn--pypal-4ve.com",        // Punycode-encoded mixed Latin + Cyrillic homograph
		"p\u03b1ypal.com",          // mixed Latin + Greek homograph
		"xN--a-eCp.rU",             // invalid Punycode ACE label
		"example.com..co.uk",       // empty interior label
		".example.com",             // leading dot
		"example.com..",            // double trailing dot
		"127.0.0.1",                // IPv4
		"192.168.0.1",              // IPv4
		"[::1]",                    // IPv6
		"example.com:443",          // port delimiter
		"https://example.com",      // URL scheme
		"user@example.com",         // userinfo
		"example.com/path",         // path
		"foo\\bar.example.com",     // backslash
		"tenant.example.com\u0085", // NEL control char
	}
	for _, host := range hostile {
		if _, err := rules.GetCookieDomain(host); err == nil {
			t.Errorf("hostile input %q unexpectedly succeeded in GetCookieDomain", host)
		}
		res := rules.Resolve(host)
		if !res.RegistrableDomain().IsNull() {
			t.Errorf("hostile input %q resolved to registrable domain %q", host, res.RegistrableDomain().String())
		}
	}

	// 3. IDNAToUnicode never fails even on invalid ACE labels (PHP parity).
	if info := domainparser.IDNAToUnicode("xn--a-ecp.ru", domainparser.IDNA2008); info.Result() != "xn--a-ecp.ru" {
		t.Errorf("IDNAToUnicode(invalid ACE) = %q, want xn--a-ecp.ru", info.Result())
	}

	// 4. Fullwidth/ideographic dot equivalents canonicalize strictly to ASCII ".".
	dotEquiv := rules.Resolve("evil\u3002github\u3002io")
	if dotEquiv.Suffix().String() != "github.io" || dotEquiv.RegistrableDomain().String() != "evil.github.io" {
		t.Errorf("ideographic dot resolution = (suffix=%q, reg=%q), want (github.io, evil.github.io)",
			dotEquiv.Suffix().String(), dotEquiv.RegistrableDomain().String())
	}

	// 5. Bare suffixes (with or without trailing dot) never yield a registrable domain.
	for _, bare := range []string{"com", "com.", "co.uk", "co.uk.", "github.io", "github.io.", "de.r.appspot.com", "de.r.appspot.com."} {
		if _, err := rules.GetCookieDomain(bare); !errors.Is(err, domainparser.ErrUnableToResolve) {
			t.Errorf("bare suffix %q expected ErrUnableToResolve, got %v", bare, err)
		}
		if res := rules.Resolve(bare); !res.RegistrableDomain().IsNull() {
			t.Errorf("bare suffix %q resolved to registrable domain %q", bare, res.RegistrableDomain().String())
		}
	}

	// 6. Metadata integrity check on bundled snapshot.
	meta := domainparser.BundledMetadata()
	if meta.PublicSuffixList.Commit == "" || meta.PublicSuffixList.SHA256 == "" || meta.IANATLDs.Version == "" || meta.IANATLDs.SHA256 == "" {
		t.Fatalf("incomplete bundled snapshot metadata: %+v", meta)
	}
}

func TestSecurityPSLFormalAlgorithmUnlistedIntermediateICANN(t *testing.T) {
	// Under the Mozilla PSL Formal Algorithm, if only "a.b.example" and "example"
	// are explicit ICANN rules, unlisted intermediate "b.example" is NOT an ICANN suffix.
	custom, err := domainparser.RulesFromString("// ===BEGIN ICANN DOMAINS===\nexample\na.b.example\n// ===END ICANN DOMAINS===\n")
	if err != nil {
		t.Fatal(err)
	}
	res, err := custom.GetICANNDomain("sub.b.example")
	if err != nil {
		t.Fatalf("GetICANNDomain(sub.b.example) failed: %v", err)
	}
	if res.Suffix().String() != "example" || res.RegistrableDomain().String() != "b.example" {
		t.Fatalf("got suffix=%q reg=%q, want suffix=example reg=b.example", res.Suffix().String(), res.RegistrableDomain().String())
	}
}

func TestSecurityURIRedactionAndRedirectRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	client := domainparser.NewRulesClient(domainparser.WithAllowHTTP(true))
	ctx := context.Background()

	// Redirects are disabled by default.
	if _, err := client.Get(ctx, srv.URL+"/redirect"); !errors.Is(err, domainparser.ErrUnavailableService) {
		t.Fatalf("expected ErrUnavailableService on redirect, got %v", err)
	}

	// Credentials and query tokens are redacted from returned error text and LoadError.Source.
	secretURL := strings.Replace(srv.URL, "http://", "http://user:supersecret@", 1) + "/fail?token=topsecret#frag"
	_, err := client.Get(ctx, secretURL)
	if err == nil {
		t.Fatal("expected error on 500 response")
	}
	if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "topsecret") || strings.Contains(err.Error(), "frag") {
		t.Fatalf("error leaked secret URI components: %v", err)
	}
	var le *domainparser.LoadError
	if errors.As(err, &le) {
		if strings.Contains(le.Source, "supersecret") || strings.Contains(le.Source, "topsecret") {
			t.Fatalf("LoadError.Source leaked secret URI components: %q", le.Source)
		}
	}
}
