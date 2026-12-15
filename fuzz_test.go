package domainparser_test

import (
	"testing"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

func FuzzParseAndResolve(f *testing.F) {
	seeds := []string{
		"",
		"example.com",
		"www.PreF.OkiNawA.jP",
		"thephpleague.github.io",
		"private.ulb.ac.be.",
		"com.",
		".com",
		"www.食狮.公司.cn",
		"www.xn--85x722f.xn--55qx5d.cn",
		"faß.de",
		"b%C3%A9b%C3%A9.be",
		"a⒈com",
		"％００.com",
		"192.168.1.2",
		"[::1]",
		"evil\u3002github\u3002io",
		"tenant.app.mtls.run.app",
		"xN--a-eCp.rU",
		"a..b.com",
		"evil%00.com",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	rules, err := domainparser.BundledRules()
	if err != nil {
		f.Fatal(err)
	}
	tlds, err := domainparser.BundledTopLevelDomains()
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, input string) {
		if d, err := domainparser.DomainFromIDNA2008(input); err == nil {
			ascii, err := d.ToASCII()
			if err == nil && !ascii.IsNull() && ascii.String() != "" {
				// Enforce hard DNS length invariants on every accepted domain.
				rel := ascii.WithoutRootLabel().String()
				if len(rel) > domainparser.MaxDomainBytes {
					t.Fatalf("accepted domain %q exceeded MaxDomainBytes: %d", input, len(rel))
				}
			}
			_ = d.ToUnicode()
			_ = d.Labels()
		}
		_, _ = domainparser.DomainFromIDNA2003(input)

		res := rules.Resolve(input)
		if !res.RegistrableDomain().IsNull() {
			// Security invariant: registrable domain must always have strictly more labels than suffix.
			if res.RegistrableDomain().Count() != res.Suffix().Count()+1 {
				t.Fatalf("input %q: registrable %q count (%d) != suffix %q count (%d)+1",
					input, res.RegistrableDomain().String(), res.RegistrableDomain().Count(),
					res.Suffix().String(), res.Suffix().Count())
			}
		}

		ianaRes := tlds.Resolve(input)
		if !ianaRes.RegistrableDomain().IsNull() && ianaRes.Suffix().Count() != 1 {
			t.Fatalf("input %q: IANA suffix %q must have 1 label", input, ianaRes.Suffix().String())
		}
	})
}

func FuzzParseRules(f *testing.F) {
	f.Add("// ===BEGIN ICANN DOMAINS===\ncom\nco.uk\n*.ck\n!www.ck\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n*.r.appspot.com\n// ===END PRIVATE DOMAINS===\n")
	f.Add("// ===BEGIN ICANN DOMAINS===\na⒈com\n// ===END ICANN DOMAINS===\n")
	f.Add("")
	f.Add("!\n*\n..\n")

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 65536 {
			return
		}
		rules, err := domainparser.RulesFromString(raw)
		if err != nil {
			return
		}
		_ = rules.Resolve("www.example.com")
		_ = rules.Resolve("www.ck")
		_ = rules.Resolve("tenant.github.io")
	})
}

func FuzzParseTopLevelDomains(f *testing.F) {
	f.Add("# Version 2026121500, Last Updated Tue Dec 15 07:07:01 2026 UTC\nCOM\nORG\nXN--P1AI\n")
	f.Add("")
	f.Add("# Version bad\nCOM\n")

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 65536 {
			return
		}
		tlds, err := domainparser.TopLevelDomainsFromString(raw)
		if err != nil {
			return
		}
		_ = tlds.Resolve("example.com")
		_ = tlds.Contains("com")
	})
}
