package laraveldomainparser_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
	"github.com/bowerbird-si/laravel-go-domain-parser/laraveldomainparser"
)

type hostForm struct {
	Host string `json:"host"`
	rule laraveldomainparser.ValidDomain
}

func (f *hostForm) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Host, f.rule))
}

func validateHost(t *testing.T, ctx context.Context, host string, r laraveldomainparser.ValidDomain) error {
	t.Helper()
	form := hostForm{Host: host, rule: r}
	errs, err := validation.Validate(ctx, &form)
	if err != nil {
		return err
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs.Messages("host"), "; "))
	}
	return nil
}

func TestValidDomainModes(t *testing.T) {
	rules, err := domainparser.BundledRules()
	if err != nil {
		t.Fatal(err)
	}
	tlds, err := domainparser.BundledTopLevelDomains()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Default KnownSuffix mode: accepts ICANN and private domains, rejects unknown TLDs, bare suffixes, IPs, trailing dots.
	knownRule := laraveldomainparser.ValidDomain{}.WithRules(rules)
	for _, okHost := range []string{
		"",
		"example.com",
		"12345.com",
		"www.163.com",
		"www.pref.okinawa.jp",
		"app.github.io",
		"bébé.be",
		"www.faß.de",
		"www.xn--fa-hia.de",
	} {
		if err := validateHost(t, ctx, okHost, knownRule); err != nil {
			t.Errorf("KnownSuffix(%q) unexpected error: %v", okHost, err)
		}
	}
	for _, badHost := range []string{
		"com",
		"com.",
		"example.com.",
		"co.uk",
		"github.io",
		"example.faketld",
		"foo_bar.com",
		"ab--cd.com",
		"192.168.1.1",
		"127.1",
		"0177.0.0.1",
		"0x7f.0.0.1",
		"2130706433",
		"foo.123",
		"[::1]",
		"evil/path.com",
		"a⒈com",
		"p\u0430ypal.com",
		"xn--pypal-4ve.com",
		strings.Repeat("a", domainparser.MaxRawInputBytes+10),
	} {
		if err := validateHost(t, ctx, badHost, knownRule); err == nil {
			t.Errorf("KnownSuffix(%q) expected failure", badHost)
		}
	}

	// IDNA2003 mode handles transitional Unicode and ACE domains.
	idna2003Rule := laraveldomainparser.ValidDomain{}.WithIDNA2003().WithRules(rules)
	if err := validateHost(t, ctx, "www.faß.de", idna2003Rule); err != nil {
		t.Errorf("IDNA2003(www.faß.de) failed: %v", err)
	}
	if err := validateHost(t, ctx, "foo_bar.com", idna2003Rule); err == nil {
		t.Error("IDNA2003(foo_bar.com) expected failure")
	}

	// ICANNOnly rejects private-only expectation? Note: app.github.io has ICANN suffix "io",
	// whereas PrivateOnly rejects example.com and accepts app.github.io!
	privRule := laraveldomainparser.ValidDomain{}.PrivateOnly().WithRules(rules)
	if err := validateHost(t, ctx, "app.github.io", privRule); err != nil {
		t.Errorf("PrivateOnly(app.github.io) failed: %v", err)
	}
	if err := validateHost(t, ctx, "example.com", privRule); err == nil {
		t.Error("PrivateOnly(example.com) expected failure")
	}

	// AllowUnknownTLD accepts example.faketld while still rejecting bare suffixes and invalid hosts.
	cookieRule := laraveldomainparser.ValidDomain{}.AllowUnknownTLD().WithRules(rules)
	if err := validateHost(t, ctx, "example.faketld", cookieRule); err != nil {
		t.Errorf("AllowUnknownTLD(example.faketld) failed: %v", err)
	}
	if err := validateHost(t, ctx, "faketld", cookieRule); err == nil {
		t.Error("AllowUnknownTLD(faketld) expected failure")
	}

	// AllowAbsolute permits trailing root dot on resolvable domains, still rejects bare "com.".
	absRule := laraveldomainparser.ValidDomain{}.AllowAbsolute().WithRules(rules)
	if err := validateHost(t, ctx, "example.com.", absRule); err != nil {
		t.Errorf("AllowAbsolute(example.com.) failed: %v", err)
	}
	if err := validateHost(t, ctx, "com.", absRule); err == nil {
		t.Error("AllowAbsolute(com.) expected failure")
	}

	// IANAOnly validates against the IANA root-zone TLD list.
	ianaRule := laraveldomainparser.ValidDomain{}.IANAOnly().WithTopLevelDomains(tlds)
	if err := validateHost(t, ctx, "example.com", ianaRule); err != nil {
		t.Errorf("IANAOnly(example.com) failed: %v", err)
	}
	if err := validateHost(t, ctx, "example.faketld", ianaRule); err == nil {
		t.Error("IANAOnly(example.faketld) expected failure")
	}

	// Custom message works.
	customRule := laraveldomainparser.ValidDomain{}.WithRules(rules).Message("Must be a valid hostname.")
	err = validateHost(t, ctx, "127.0.0.1", customRule)
	if err == nil || !strings.Contains(err.Error(), "Must be a valid hostname.") {
		t.Fatalf("custom message error = %v", err)
	}
}
