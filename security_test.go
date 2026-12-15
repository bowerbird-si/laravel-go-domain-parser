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
		"foo_bar.com",
		"ab--cd.com",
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
		"127.0.0.1",                // canonical IPv4
		"127.0.0.1.",               // trailing-dot IPv4
		"127.1",                    // WHATWG shortened IPv4
		"0177.0.0.1",               // WHATWG octal IPv4
		"0x7f.0.0.1",               // WHATWG hex IPv4
		"0x7f.0x",                  // WHATWG bare 0x IPv4
		"foo.0x100000000",          // WHATWG >32-bit hex final label
		"2130706433",               // WHATWG 32-bit decimal IPv4
		"foo.123",                  // WHATWG numeric final label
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

	// 7. Numeric non-final labels remain valid DNS hosts (e.g. 12345.com, www.163.com),
	//    while RegisteredName IPv4 values are still rejected unconditionally at resolver boundaries.
	for _, validNumeric := range []string{"12345.com", "www.163.com"} {
		res, err := rules.GetCookieDomain(validNumeric)
		if err != nil || !res.Suffix().IsICANN() {
			t.Errorf("numeric SLD host %q expected valid ICANN resolution, got (%+v, %v)", validNumeric, res, err)
		}
	}
	regIP, err := domainparser.RegisteredNameFromIDNA2008("192.0.2.1")
	if err != nil {
		t.Fatalf("RegisteredNameFromIDNA2008(192.0.2.1) failed: %v", err)
	}
	if _, err := rules.GetCookieDomainFor(regIP); !errors.Is(err, domainparser.ErrSyntax) {
		t.Errorf("GetCookieDomainFor(RegisteredName IPv4) expected ErrSyntax, got %v", err)
	}
	tlds, err := domainparser.BundledTopLevelDomains()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tlds.GetIANADomainFor(regIP); !errors.Is(err, domainparser.ErrSyntax) {
		t.Errorf("GetIANADomainFor(RegisteredName IPv4) expected ErrSyntax, got %v", err)
	}
}

func TestSecurityResolvedMutationsReResolve(t *testing.T) {
	rules, err := domainparser.BundledRules()
	if err != nil {
		t.Fatal(err)
	}

	// Mutating example.io -> github.io must fail just like a fresh GetCookieDomain("github.io").
	base, err := rules.GetCookieDomain("example.io")
	if err != nil {
		t.Fatalf("GetCookieDomain(example.io) failed: %v", err)
	}
	if mutated, err := base.WithSecondLevelDomain("github"); err == nil {
		t.Fatalf("expected WithSecondLevelDomain(github) on example.io to fail as bare private suffix, got reg=%q suffix=%q",
			mutated.RegistrableDomain().String(), mutated.Suffix().String())
	} else if !errors.Is(err, domainparser.ErrUnableToResolve) {
		t.Fatalf("expected ErrUnableToResolve, got %v", err)
	}

	// Mutating app.example.io -> app.github.io must update suffix to private github.io.
	subBase, err := rules.GetCookieDomain("app.example.io")
	if err != nil {
		t.Fatal(err)
	}
	mutatedSub, err := subBase.WithSecondLevelDomain("github")
	if err != nil {
		t.Fatalf("WithSecondLevelDomain(github) on app.example.io failed: %v", err)
	}
	fresh, err := rules.GetCookieDomain("app.github.io")
	if err != nil {
		t.Fatal(err)
	}
	if mutatedSub.Suffix().String() != fresh.Suffix().String() ||
		mutatedSub.Suffix().IsPrivate() != fresh.Suffix().IsPrivate() ||
		mutatedSub.RegistrableDomain().String() != fresh.RegistrableDomain().String() ||
		mutatedSub.SubDomain().String() != fresh.SubDomain().String() {
		t.Fatalf("mutated app.github.io = (suffix=%q priv=%v reg=%q sub=%q), want fresh (%q, %v, %q, %q)",
			mutatedSub.Suffix().String(), mutatedSub.Suffix().IsPrivate(), mutatedSub.RegistrableDomain().String(), mutatedSub.SubDomain().String(),
			fresh.Suffix().String(), fresh.Suffix().IsPrivate(), fresh.RegistrableDomain().String(), fresh.SubDomain().String())
	}

	// Mutating suffix of example.com to github.io re-resolves as private suffix github.io.
	comBase, err := rules.GetCookieDomain("example.com")
	if err != nil {
		t.Fatal(err)
	}
	mutatedSuffix, err := comBase.WithSuffixString("github.io")
	if err != nil {
		t.Fatalf("WithSuffixString(github.io) failed: %v", err)
	}
	if !mutatedSuffix.Suffix().IsPrivate() || mutatedSuffix.Suffix().String() != "github.io" || mutatedSuffix.RegistrableDomain().String() != "example.github.io" {
		t.Fatalf("unexpected mutated suffix result: suffix=%q priv=%v reg=%q",
			mutatedSuffix.Suffix().String(), mutatedSuffix.Suffix().IsPrivate(), mutatedSuffix.RegistrableDomain().String())
	}

	// Unresolved fallback from Resolve("github") retains its *Rules origin so a
	// subsequent WithSuffix(io) produces "github.io", re-resolves it, and fails as a bare private suffix.
	unresolved := rules.Resolve("github")
	ioSuffix, err := domainparser.SuffixFromICANN("io")
	if err != nil {
		t.Fatal(err)
	}
	if forged, err := unresolved.WithSuffix(ioSuffix); err == nil {
		t.Fatalf("expected Resolve(github).WithSuffix(io) to re-resolve and fail, got reg=%q suffix=%q",
			forged.RegistrableDomain().String(), forged.Suffix().String())
	} else if !errors.Is(err, domainparser.ErrUnableToResolve) {
		t.Fatalf("expected ErrUnableToResolve on unresolved WithSuffix, got %v", err)
	}

	// Numeric SLD mutation (12345.com) and IPv4-shaped subdomain (192.0.2.1.example.com) succeed.
	numMut, err := comBase.WithSecondLevelDomain("12345")
	if err != nil || numMut.RegistrableDomain().String() != "12345.com" {
		t.Fatalf("WithSecondLevelDomain(12345) = (%q, %v)", numMut.RegistrableDomain().String(), err)
	}
	ipSubMut, err := comBase.WithSubDomain("192.0.2.1")
	if err != nil || ipSubMut.Domain().String() != "192.0.2.1.example.com" {
		t.Fatalf("WithSubDomain(192.0.2.1) = (%q, %v)", ipSubMut.Domain().String(), err)
	}
}

func TestSecurityIDNAHelpersAndErrorBounds(t *testing.T) {
	// IDNAToASCII enforces STD3 LDH and DNS label bounds on ASCII inputs, and classifies empty "xn--" as InvalidACELabel.
	for _, bad := range []string{"foo_bar.com", "ab--cd.com", strings.Repeat("a", 64) + ".com", "-bad.com", "bad-.com"} {
		if _, err := domainparser.IDNAToASCII(bad, domainparser.IDNA2008); !errors.Is(err, domainparser.ErrSyntax) {
			t.Errorf("IDNAToASCII(%q) expected ErrSyntax, got %v", bad, err)
		}
	}
	if _, err := domainparser.IDNAToASCII("xn--.com", domainparser.IDNA2008); !errors.Is(err, domainparser.ErrSyntax) {
		t.Fatalf("IDNAToASCII(xn--.com) expected ErrSyntax, got %v", err)
	} else {
		var se *domainparser.SyntaxError
		if !errors.As(err, &se) || se.IDNAInfo == nil || se.IDNAInfo.Errors() != domainparser.IDNAErrorInvalidACELabel {
			t.Fatalf("IDNAToASCII(xn--.com) IDNAInfo = %+v, want IDNAErrorInvalidACELabel (%d)", se.IDNAInfo, domainparser.IDNAErrorInvalidACELabel)
		}
	}

	// IDNAToUnicode preserves uppercase ACE (matching PHP) and refuses to decode mixed-script homographs.
	if info := domainparser.IDNAToUnicode("XN--FA-HIA.DE", domainparser.IDNA2008); info.Result() != "XN--FA-HIA.DE" {
		t.Errorf("IDNAToUnicode(XN--FA-HIA.DE) = %q, want XN--FA-HIA.DE", info.Result())
	}
	if info := domainparser.IDNAToUnicode("xn--pypal-4ve.com", domainparser.IDNA2008); info.Result() != "xn--pypal-4ve.com" {
		t.Errorf("IDNAToUnicode(mixed-script ACE) = %q, want unchanged ACE", info.Result())
	}
	huge := strings.Repeat("A", domainparser.MaxRawInputBytes+500)
	if info := domainparser.IDNAToUnicode(huge, domainparser.IDNA2008); info.Result() != huge {
		t.Errorf("IDNAToUnicode(oversized) modified oversized input instead of returning early")
	}

	// Oversized input errors stay constant-size and do not retain the full payload.
	_, err := domainparser.DomainFromIDNA2008(strings.Repeat("x", 4096))
	var se *domainparser.SyntaxError
	if !errors.As(err, &se) {
		t.Fatalf("expected *SyntaxError, got %v", err)
	}
	if len(se.Host) > 160 || len(se.Error()) > 300 {
		t.Fatalf("oversized SyntaxError was not bounded: host len=%d msg len=%d", len(se.Host), len(se.Error()))
	}

	// Transitional (IDNA2003) vs non-transitional (IDNA2008) round-trip behavior.
	a2008, err := domainparser.IDNAToASCII("www.faß.de", domainparser.IDNA2008)
	if err != nil || a2008.Result() != "www.xn--fa-hia.de" || !a2008.IsTransitionalDifferent() {
		t.Fatalf("IDNA2008 ToASCII(www.faß.de) = (%+v, %v)", a2008, err)
	}
	if u2008 := domainparser.IDNAToUnicode(a2008.Result(), domainparser.IDNA2008); u2008.Result() != "www.faß.de" {
		t.Fatalf("IDNA2008 ToUnicode round-trip = %q, want www.faß.de", u2008.Result())
	}
	a2003, err := domainparser.IDNAToASCII("www.faß.de", domainparser.IDNA2003)
	if err != nil || a2003.Result() != "www.fass.de" || !a2003.IsTransitionalDifferent() {
		t.Fatalf("IDNA2003 ToASCII(www.faß.de) = (%+v, %v)", a2003, err)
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
		case "/bad-redirect":
			w.Header().Set("Location", "http://user:locsecret@evil.example.com:badport/path?tok=locquery")
			w.WriteHeader(http.StatusFound)
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	client := domainparser.NewRulesClient(domainparser.WithAllowHTTP(true))
	ctx := context.Background()

	// Redirects are disabled by default, including when a caller supplies a custom *http.Client
	// or custom http.RoundTripper via WithHTTPTransport.
	if _, err := client.Get(ctx, srv.URL+"/redirect"); !errors.Is(err, domainparser.ErrUnavailableService) {
		t.Fatalf("expected ErrUnavailableService on redirect, got %v", err)
	}
	customClient := domainparser.NewRulesClient(
		domainparser.WithAllowHTTP(true),
		domainparser.WithHTTPClient(&http.Client{}),
	)
	if _, err := customClient.Get(ctx, srv.URL+"/redirect"); !errors.Is(err, domainparser.ErrUnavailableService) {
		t.Fatalf("expected custom *http.Client to refuse redirects, got %v", err)
	}
	transportClient := domainparser.NewRulesClient(
		domainparser.WithAllowHTTP(true),
		domainparser.WithHTTPTransport(srv.Client().Transport),
	)
	if _, err := transportClient.Get(ctx, srv.URL+"/redirect"); !errors.Is(err, domainparser.ErrUnavailableService) {
		t.Fatalf("expected WithHTTPTransport client to refuse redirects, got %v", err)
	}

	// Credentials and query tokens are redacted across the ENTIRE error tree
	// (including multi-unwrap LoadError.Unwrap() []error and malformed redirect Location headers).
	checkErrorTree := func(t *testing.T, err error, secrets ...string) {
		t.Helper()
		var walk func(e error)
		walk = func(e error) {
			if e == nil {
				return
			}
			for _, sec := range secrets {
				if strings.Contains(e.Error(), sec) {
					t.Fatalf("error tree node %T leaked secret %q: %v", e, sec, e)
				}
			}
			if multi, ok := e.(interface{ Unwrap() []error }); ok {
				for _, child := range multi.Unwrap() {
					walk(child)
				}
				return
			}
			walk(errors.Unwrap(e))
		}
		walk(err)
	}

	secretURL := strings.Replace(srv.URL, "http://", "http://user:supersecret@", 1) + "/redirect?token=topsecret#frag"
	_, err := client.Get(ctx, secretURL)
	if err == nil {
		t.Fatal("expected error on redirect response")
	}
	checkErrorTree(t, err, "supersecret", "topsecret", "frag")
	var le *domainparser.LoadError
	if errors.As(err, &le) {
		if strings.Contains(le.Source, "supersecret") || strings.Contains(le.Source, "topsecret") {
			t.Fatalf("LoadError.Source leaked secret URI components: %q", le.Source)
		}
	}

	badLocURL := strings.Replace(srv.URL, "http://", "http://user:supersecret@", 1) + "/bad-redirect?token=topsecret"
	_, badLocErr := client.Get(ctx, badLocURL)
	if badLocErr == nil {
		t.Fatal("expected error on malformed redirect Location")
	}
	checkErrorTree(t, badLocErr, "supersecret", "topsecret", "locsecret", "locquery")
}
