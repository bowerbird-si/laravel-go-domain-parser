package domainparser_test

import (
	"errors"
	"strings"
	"testing"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

func TestRulesResolveAndSections(t *testing.T) {
	rules, err := domainparser.BundledRules()
	if err != nil {
		t.Fatalf("BundledRules() failed: %v", err)
	}
	if rules.ICANNRuleCount() < 1000 || rules.PrivateRuleCount() < 500 {
		t.Fatalf("unexpected rule counts: icann=%d private=%d", rules.ICANNRuleCount(), rules.PrivateRuleCount())
	}

	// ICANN domain.
	res := rules.Resolve("www.PreF.OkiNawA.jP")
	if res.Domain().String() != "www.pref.okinawa.jp" ||
		res.SubDomain().String() != "www" ||
		res.SecondLevelDomain().String() != "pref" ||
		res.RegistrableDomain().String() != "pref.okinawa.jp" ||
		res.Suffix().String() != "okinawa.jp" ||
		!res.Suffix().IsICANN() || !res.Suffix().IsKnown() || res.Suffix().IsPrivate() {
		t.Fatalf("unexpected ICANN resolution: %+v", res)
	}

	// Private domain.
	priv := rules.Resolve("thephpleague.github.io")
	if priv.Suffix().String() != "github.io" || !priv.Suffix().IsPrivate() || priv.Suffix().IsICANN() || !priv.Suffix().IsKnown() {
		t.Fatalf("unexpected private resolution: %+v", priv)
	}
	if _, err := rules.GetPrivateDomain("thephpleague.github.io"); err != nil {
		t.Fatalf("GetPrivateDomain failed: %v", err)
	}
	icannView, err := rules.GetICANNDomain("thephpleague.github.io")
	if err != nil || icannView.Suffix().String() != "io" || icannView.RegistrableDomain().String() != "github.io" {
		t.Fatalf("GetICANNDomain(github.io) = (%+v, %v)", icannView, err)
	}

	// Unknown TLD.
	unk, err := rules.GetCookieDomain("www.example.faketld")
	if err != nil {
		t.Fatalf("GetCookieDomain unknown TLD failed: %v", err)
	}
	if unk.Suffix().String() != "faketld" || unk.Suffix().IsKnown() || unk.RegistrableDomain().String() != "example.faketld" {
		t.Fatalf("unexpected unknown TLD resolution: %+v", unk)
	}
	if _, err := rules.GetICANNDomain("www.example.faketld"); !errors.Is(err, domainparser.ErrMissingSuffix) {
		t.Fatalf("expected ErrMissingSuffix for unknown TLD in ICANN mode, got %v", err)
	}
	if _, err := rules.GetPrivateDomain("private.ulb.ac.be"); !errors.Is(err, domainparser.ErrMissingSuffix) {
		t.Fatalf("expected ErrMissingSuffix for ICANN domain in Private mode, got %v", err)
	}

	// Absolute domain.
	abs, err := rules.GetICANNDomain("private.ulb.ac.be.")
	if err != nil || abs.String() != "private.ulb.ac.be." || abs.Suffix().String() != "ac.be" {
		t.Fatalf("absolute ICANN = (%+v, %v)", abs, err)
	}

	// Bare TLD and absolute bare TLD must never yield a registrable domain.
	for _, bare := range []string{"COM", "com", "com.", "ac.be", "ac.be.", "github.io", "github.io."} {
		r := rules.Resolve(bare)
		if !r.Suffix().IsNull() || !r.RegistrableDomain().IsNull() {
			t.Errorf("Resolve(%q) unexpectedly resolved suffix=%q reg=%q", bare, r.Suffix().String(), r.RegistrableDomain().String())
		}
		if _, err := rules.GetCookieDomain(bare); !errors.Is(err, domainparser.ErrUnableToResolve) {
			t.Errorf("GetCookieDomain(%q) err = %v, want ErrUnableToResolve", bare, err)
		}
	}

	// Private rule path intermediate labels must not match as private suffixes (PHP issue #321 / 6.4+).
	privateIntermediate := []struct {
		host      string
		suffix    string
		isPrivate bool
		reg       string
	}{
		{"nabu.casa", "casa", false, "nabu.casa"},
		{"www.nabu.casa", "casa", false, "nabu.casa"},
		{"r.appspot.com", "appspot.com", true, "r.appspot.com"},
		{"test-domain.de.r.appspot.com", "de.r.appspot.com", true, "test-domain.de.r.appspot.com"},
		{"test-domain.eu.org", "eu.org", true, "test-domain.eu.org"},
		{"test-domain.lt.eu.org", "lt.eu.org", true, "test-domain.lt.eu.org"},
		// Overlapping wildcards (*.run.app and *.mtls.run.app) must pick longest match.
		{"tenant.app.mtls.run.app", "app.mtls.run.app", true, "tenant.app.mtls.run.app"},
	}
	for _, tc := range privateIntermediate {
		r := rules.Resolve(tc.host)
		if r.Suffix().String() != tc.suffix || r.Suffix().IsPrivate() != tc.isPrivate || r.RegistrableDomain().String() != tc.reg {
			t.Errorf("Resolve(%q) = (suffix=%q priv=%v reg=%q), want (%q, %v, %q)",
				tc.host, r.Suffix().String(), r.Suffix().IsPrivate(), r.RegistrableDomain().String(),
				tc.suffix, tc.isPrivate, tc.reg)
		}
	}
}

func TestRulesParseErrorsAndBounds(t *testing.T) {
	invalidPSL := "// ===BEGIN ICANN DOMAINS===\ncom\na⒈com\n// ===END ICANN DOMAINS===\n"
	if _, err := domainparser.RulesFromString(invalidPSL); !errors.Is(err, domainparser.ErrUnableToLoadPublicSuffixList) {
		t.Fatalf("expected ErrUnableToLoadPublicSuffixList, got %v", err)
	}

	if _, err := domainparser.RulesFromFile("/nonexistent/path/public_suffix_list.dat"); !errors.Is(err, domainparser.ErrUnableToLoadResource) {
		t.Fatalf("expected ErrUnableToLoadResource for missing file, got %v", err)
	}

	big := strings.NewReader("// ===BEGIN ICANN DOMAINS===\n" + strings.Repeat("com\n", 100))
	if _, err := domainparser.RulesFromReader(big, domainparser.WithMaxListBytes(64)); !errors.Is(err, domainparser.ErrListTooLarge) {
		t.Fatalf("expected ErrListTooLarge, got %v", err)
	}
}
