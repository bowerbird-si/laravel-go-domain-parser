package domainparser_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

func TestTopLevelDomainsBundledAndResolution(t *testing.T) {
	tlds, err := domainparser.BundledTopLevelDomains()
	if err != nil {
		t.Fatalf("BundledTopLevelDomains() failed: %v", err)
	}
	if tlds.IsEmpty() || tlds.Count() < 1000 {
		t.Fatalf("unexpected TLD count: %d", tlds.Count())
	}
	if tlds.Version() == "" || tlds.LastUpdated().IsZero() {
		t.Fatalf("missing version/lastUpdated: %q %v", tlds.Version(), tlds.LastUpdated())
	}
	if !tlds.Contains("COM") || !tlds.Contains("рф") || tlds.Contains("FAKETLD") {
		t.Fatal("unexpected Contains results")
	}

	res, err := tlds.GetIANADomain("www.PreF.OkiNawA.jP")
	if err != nil {
		t.Fatalf("GetIANADomain failed: %v", err)
	}
	if res.Suffix().String() != "jp" || !res.Suffix().IsIANA() || res.RegistrableDomain().String() != "okinawa.jp" || res.SubDomain().String() != "www.pref" {
		t.Fatalf("unexpected IANA resolution: %+v", res)
	}

	abs := tlds.Resolve("example.com.")
	if abs.String() != "example.com." || !abs.Suffix().IsIANA() || abs.Suffix().String() != "com" {
		t.Fatalf("unexpected absolute IANA resolution: %+v", abs)
	}

	if _, err := tlds.GetIANADomain("localhost"); !errors.Is(err, domainparser.ErrUnableToResolve) {
		t.Fatalf("expected ErrUnableToResolve for localhost, got %v", err)
	}
	if _, err := tlds.GetIANADomain("localhost."); !errors.Is(err, domainparser.ErrUnableToResolve) {
		t.Fatalf("expected ErrUnableToResolve for localhost., got %v", err)
	}
	if _, err := tlds.GetIANADomain("###"); !errors.Is(err, domainparser.ErrSyntax) {
		t.Fatalf("expected ErrSyntax for ###, got %v", err)
	}
	if r := tlds.Resolve("###"); !r.IsNull() || r.Suffix().IsIANA() {
		t.Fatalf("expected null unresolved domain for ###, got %+v", r)
	}
}

func TestTopLevelDomainsParsing(t *testing.T) {
	sample := "# Version 2018082200, Last Updated Wed Aug 22 07:07:01 2018 UTC\nCOM\nORG\nXN--P1AI\n"
	tlds, err := domainparser.TopLevelDomainsFromString(sample)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if tlds.Version() != "2018082200" || tlds.Count() != 3 {
		t.Fatalf("version=%q count=%d", tlds.Version(), tlds.Count())
	}
	wantTime := time.Date(2018, 8, 22, 7, 7, 1, 0, time.UTC)
	if !tlds.LastUpdated().Equal(wantTime) {
		t.Fatalf("lastUpdated = %v, want %v", tlds.LastUpdated(), wantTime)
	}

	invalidCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"invalid header", "# Version 2018082200\nCOM\n"},
		{"double header", sample + "# Version 2018082200, Last Updated Wed Aug 22 07:07:01 2018 UTC\nNET\n"},
		{"header not first", "COM\n# Version 2018082200, Last Updated Wed Aug 22 07:07:01 2018 UTC\n"},
		{"multi-label tld", "# Version 2018082200, Last Updated Wed Aug 22 07:07:01 2018 UTC\nGITHUB.COM\n"},
		{"invalid idna tld", "# Version 2018082200, Last Updated Wed Aug 22 07:07:01 2018 UTC\n%ef%bc%85%ef%bc%94%ef%bc%91\n"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := domainparser.TopLevelDomainsFromString(tc.raw); !errors.Is(err, domainparser.ErrUnableToLoadTopLevelDomainList) {
				t.Fatalf("got err=%v, want ErrUnableToLoadTopLevelDomainList", err)
			}
		})
	}

	if _, err := domainparser.TopLevelDomainsFromReader(strings.NewReader(sample), domainparser.WithMaxListBytes(16)); !errors.Is(err, domainparser.ErrListTooLarge) {
		t.Fatalf("expected ErrListTooLarge, got %v", err)
	}
}
