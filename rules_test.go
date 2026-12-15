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

	// String constructors enforce byte bounds before parsing.
	if _, err := domainparser.RulesFromString("// ===BEGIN ICANN DOMAINS===\n"+strings.Repeat("com\n", 100)+"// ===END ICANN DOMAINS===\n", domainparser.WithMaxListBytes(64)); !errors.Is(err, domainparser.ErrListTooLarge) {
		t.Fatalf("expected ErrListTooLarge from RulesFromString, got %v", err)
	}
	if _, err := domainparser.TopLevelDomainsFromString("# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\n"+strings.Repeat("COM\n", 100), domainparser.WithMaxListBytes(64)); !errors.Is(err, domainparser.ErrListTooLarge) {
		t.Fatalf("expected ErrListTooLarge from TopLevelDomainsFromString, got %v", err)
	}

	// Empty, HTML, sectionless, unclosed, and missing-PRIVATE PSL payloads are rejected.
	invalidSnapshots := []string{
		"",
		"<html><body>maintenance</body></html>",
		"// ===BEGIN ICANN DOMAINS===\n// ===END ICANN DOMAINS===\n",
		"// ===BEGIN ICANN DOMAINS===\ncom\n",
		"// ===BEGIN ICANN DOMAINS===\ncom\n// ===END PRIVATE DOMAINS===\n",
	}
	for i, raw := range invalidSnapshots {
		if _, err := domainparser.RulesFromString(raw); !errors.Is(err, domainparser.ErrUnableToLoadPublicSuffixList) {
			t.Errorf("invalid snapshot #%d expected ErrUnableToLoadPublicSuffixList, got %v", i, err)
		}
	}
	icannOnly := "// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n"
	if _, err := domainparser.RulesFromString(icannOnly, domainparser.WithRequirePrivateSection(true)); !errors.Is(err, domainparser.ErrUnableToLoadPublicSuffixList) {
		t.Fatalf("expected ErrUnableToLoadPublicSuffixList when PRIVATE section is required, got %v", err)
	}

	// Interior and repeated wildcards are rejected per PSL grammar.
	for _, badRule := range []string{"foo.*.com", "*.*.com", "a.*.b.com", "!foo.*.com"} {
		psl := "// ===BEGIN ICANN DOMAINS===\ncom\n" + badRule + "\n// ===END ICANN DOMAINS===\n"
		if _, err := domainparser.RulesFromString(psl); !errors.Is(err, domainparser.ErrUnableToLoadPublicSuffixList) {
			t.Errorf("invalid wildcard rule %q expected ErrUnableToLoadPublicSuffixList, got %v", badRule, err)
		}
	}

	// IANA header with zero records is rejected.
	if _, err := domainparser.TopLevelDomainsFromString("# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\n"); !errors.Is(err, domainparser.ErrUnableToLoadTopLevelDomainList) {
		t.Fatalf("expected ErrUnableToLoadTopLevelDomainList for zero-record IANA list, got %v", err)
	}
}

func TestRulesCrossSectionFormalAlgorithm(t *testing.T) {
	// 1. Private-only PSL matches PRIVATE rules even when ICANN has zero matches.
	privateOnly, err := domainparser.RulesFromString("// ===BEGIN PRIVATE DOMAINS===\ncustom.internal\n// ===END PRIVATE DOMAINS===\n")
	if err != nil {
		t.Fatalf("RulesFromString(privateOnly) failed: %v", err)
	}
	res, err := privateOnly.GetCookieDomain("app.custom.internal")
	if err != nil {
		t.Fatalf("GetCookieDomain(app.custom.internal) failed: %v", err)
	}
	if !res.Suffix().IsPrivate() || res.Suffix().String() != "custom.internal" || res.RegistrableDomain().String() != "app.custom.internal" {
		t.Fatalf("unexpected private-only resolution: suffix=%q priv=%v reg=%q",
			res.Suffix().String(), res.Suffix().IsPrivate(), res.RegistrableDomain().String())
	}

	// 2. Cross-section exception precedence: ICANN exception "!x.test" takes precedence
	//    over exact PRIVATE rule "x.test" per Mozilla PSL Formal Algorithm.
	cross, err := domainparser.RulesFromString(
		"// ===BEGIN ICANN DOMAINS===\n*.test\n!x.test\n// ===END ICANN DOMAINS===\n" +
			"// ===BEGIN PRIVATE DOMAINS===\nx.test\n// ===END PRIVATE DOMAINS===\n",
	)
	if err != nil {
		t.Fatalf("RulesFromString(cross) failed: %v", err)
	}
	got, err := cross.GetCookieDomain("sub.x.test")
	if err != nil {
		t.Fatalf("GetCookieDomain(sub.x.test) failed: %v", err)
	}
	if !got.Suffix().IsICANN() || got.Suffix().String() != "test" || got.RegistrableDomain().String() != "x.test" {
		t.Fatalf("expected ICANN exception !x.test to prevail (suffix=test reg=x.test), got suffix=%q icann=%v reg=%q",
			got.Suffix().String(), got.Suffix().IsICANN(), got.RegistrableDomain().String())
	}

	// 3. Inline-annotated PSL rules (rule token followed by whitespace and "// comment")
	//    must be loaded per PSL Format Entry Specification, never silently skipped.
	annotated, err := domainparser.RulesFromString(
		"// ===BEGIN ICANN DOMAINS===\nio // British Indian Ocean Territory\n// ===END ICANN DOMAINS===\n" +
			"// ===BEGIN PRIVATE DOMAINS===\ngithub.io // GitHub Pages\n// ===END PRIVATE DOMAINS===\n",
	)
	if err != nil {
		t.Fatalf("RulesFromString(annotated) failed: %v", err)
	}
	if _, err := annotated.GetCookieDomain("github.io"); !errors.Is(err, domainparser.ErrUnableToResolve) {
		t.Fatalf("annotated PRIVATE rule github.io was skipped; expected ErrUnableToResolve, got %v", err)
	}
	annSub, err := annotated.GetCookieDomain("tenant.github.io")
	if err != nil || !annSub.Suffix().IsPrivate() || annSub.Suffix().String() != "github.io" {
		t.Fatalf("annotated PRIVATE resolution = (%+v, %v)", annSub, err)
	}
}
