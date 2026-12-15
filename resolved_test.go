package domainparser_test

import (
	"errors"
	"testing"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

func TestSuffixConstructorsAndPredicates(t *testing.T) {
	icann, err := domainparser.SuffixFromICANN("ac.be")
	if err != nil {
		t.Fatal(err)
	}
	if !icann.IsKnown() || !icann.IsPublicSuffix() || !icann.IsICANN() || icann.IsPrivate() || icann.IsIANA() {
		t.Fatalf("unexpected ICANN suffix flags: %+v", icann)
	}

	priv, err := domainparser.SuffixFromPrivate("github.io")
	if err != nil {
		t.Fatal(err)
	}
	if !priv.IsKnown() || !priv.IsPublicSuffix() || !priv.IsPrivate() || priv.IsICANN() || priv.IsIANA() {
		t.Fatalf("unexpected Private suffix flags: %+v", priv)
	}

	iana, err := domainparser.SuffixFromIANA("be")
	if err != nil {
		t.Fatal(err)
	}
	if !iana.IsKnown() || !iana.IsIANA() || iana.IsPublicSuffix() {
		t.Fatalf("unexpected IANA suffix flags: %+v", iana)
	}
	if _, err := domainparser.SuffixFromIANA("ac.be"); !errors.Is(err, domainparser.ErrInvalidSuffix) {
		t.Fatalf("expected ErrInvalidSuffix for multi-label IANA, got %v", err)
	}

	if _, err := domainparser.SuffixFromUnknown(""); !errors.Is(err, domainparser.ErrInvalidSuffix) {
		t.Fatalf("expected ErrInvalidSuffix for empty suffix, got %v", err)
	}
	if _, err := domainparser.SuffixFromUnknown("foo."); !errors.Is(err, domainparser.ErrInvalidSuffix) {
		t.Fatalf("expected ErrInvalidSuffix for absolute suffix, got %v", err)
	}
}

func TestResolvedDomainMutations(t *testing.T) {
	rules, err := domainparser.BundledRules()
	if err != nil {
		t.Fatal(err)
	}
	res, err := rules.GetCookieDomain("shop.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if res.SubDomain().String() != "shop" ||
		res.SecondLevelDomain().String() != "example" ||
		res.RegistrableDomain().String() != "example.com" ||
		res.Suffix().String() != "com" {
		t.Fatalf("unexpected initial resolution: %+v", res)
	}

	alt, err := res.WithSubDomain("foo.bar")
	if err != nil {
		t.Fatal(err)
	}
	alt, err = alt.WithSecondLevelDomain("test")
	if err != nil {
		t.Fatal(err)
	}
	alt, err = alt.WithSuffixString("example")
	if err != nil {
		t.Fatal(err)
	}
	if alt.String() != "foo.bar.test.example" {
		t.Fatalf("got %q, want foo.bar.test.example", alt.String())
	}
	if alt.Suffix().IsKnown() {
		t.Fatal("expected unknown suffix after WithSuffixString")
	}

	noSub, err := res.WithoutSubDomain()
	if err != nil || noSub.String() != "example.com" || !noSub.SubDomain().IsNull() {
		t.Fatalf("WithoutSubDomain = %q, subNull=%v, err=%v", noSub.String(), noSub.SubDomain().IsNull(), err)
	}

	// IP-like subdomain preserved as RegisteredName.
	cf, err := rules.GetCookieDomain("cloudflare-dns.com")
	if err != nil {
		t.Fatal(err)
	}
	withIPSub, err := cf.WithSubDomain("1.1.1.1")
	if err != nil || withIPSub.String() != "1.1.1.1.cloudflare-dns.com" || withIPSub.SubDomain().String() != "1.1.1.1" {
		t.Fatalf("IP-like subdomain = %q (sub=%q), err=%v", withIPSub.String(), withIPSub.SubDomain().String(), err)
	}

	// Absolute domain preserves trailing dot across mutations.
	absRes, err := res.WithRootLabel()
	if err != nil || !absRes.IsAbsolute() || absRes.String() != "shop.example.com." {
		t.Fatalf("WithRootLabel = %q, err=%v", absRes.String(), err)
	}
	if absRes.RegistrableDomain().String() != "example.com" || absRes.Suffix().String() != "com" {
		t.Fatalf("absolute components: reg=%q suffix=%q", absRes.RegistrableDomain().String(), absRes.Suffix().String())
	}

	// Invalid SLD mutations.
	if _, err := res.WithSecondLevelDomain("a.b"); !errors.Is(err, domainparser.ErrInvalidSecondLevelDomain) {
		t.Fatalf("expected ErrInvalidSecondLevelDomain, got %v", err)
	}
	if _, err := res.WithSubDomain(""); !errors.Is(err, domainparser.ErrSyntax) {
		t.Fatalf("expected ErrSyntax for empty subdomain, got %v", err)
	}
}
