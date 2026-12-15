package domainparser_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

type fixtureFile struct {
	Group string        `json:"group"`
	Cases []fixtureCase `json:"cases"`
}

type fixtureCase struct {
	ID  string          `json:"id"`
	Fn  string          `json:"fn"`
	In  json.RawMessage `json:"in"`
	Out fixtureOut      `json:"out"`
}

type fixtureOut struct {
	OK         json.RawMessage `json:"ok"`
	Error      string          `json:"error"`
	Domain     *string         `json:"domain"`
	IDNAErrors *uint32         `json:"idna_errors"`
	StatusCode *int            `json:"status_code"`
}

type domainSnapshot struct {
	Value      *string  `json:"value"`
	ToString   string   `json:"to_string"`
	Count      int      `json:"count"`
	Labels     []string `json:"labels"`
	IsASCII    bool     `json:"is_ascii"`
	IsAbsolute bool     `json:"is_absolute"`
	ASCII      *string  `json:"ascii"`
	Unicode    *string  `json:"unicode"`
}

type suffixSnapshot struct {
	Value          *string `json:"value"`
	ToString       string  `json:"to_string"`
	Count          int     `json:"count"`
	IsKnown        bool    `json:"is_known"`
	IsPublicSuffix bool    `json:"is_public_suffix"`
	IsICANN        bool    `json:"is_icann"`
	IsPrivate      bool    `json:"is_private"`
	IsIANA         bool    `json:"is_iana"`
	IsAbsolute     bool    `json:"is_absolute"`
	ASCII          *string `json:"ascii"`
	Unicode        *string `json:"unicode"`
}

type resolvedSnapshot struct {
	Value             *string        `json:"value"`
	ToString          string         `json:"to_string"`
	Count             int            `json:"count"`
	IsAbsolute        bool           `json:"is_absolute"`
	Domain            *string        `json:"domain"`
	RegistrableDomain *string        `json:"registrable_domain"`
	SecondLevelDomain *string        `json:"second_level_domain"`
	SubDomain         *string        `json:"sub_domain"`
	Suffix            suffixSnapshot `json:"suffix"`
	ASCII             *string        `json:"ascii"`
	Unicode           *string        `json:"unicode"`
}

func fixturesDir() string {
	if env := os.Getenv("CONFORMANCE_FIXTURES_DIR"); env != "" {
		return env
	}
	return filepath.Join("testdata", "conformance")
}

func loadFixtureGroup(t *testing.T, filename string) fixtureFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixturesDir(), filename))
	if err != nil {
		t.Fatalf("read fixture %s: %v", filename, err)
	}
	var f fixtureFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("unmarshal fixture %s: %v", filename, err)
	}
	return f
}

func strPtrOrNil(d domainparser.Domain) *string {
	v, ok := d.Value()
	if !ok {
		return nil
	}
	return &v
}

func captureDomain(t *testing.T, id string, d domainparser.Domain) domainSnapshot {
	t.Helper()
	ascii, err := d.ToASCII()
	if err != nil {
		t.Fatalf("case %s: ToASCII() unexpected error: %v", id, err)
	}
	uni := d.ToUnicode()
	labels := d.Labels()
	if labels == nil {
		labels = []string{}
	}
	return domainSnapshot{
		Value:      strPtrOrNil(d),
		ToString:   d.String(),
		Count:      d.Count(),
		Labels:     labels,
		IsASCII:    d.IsASCII(),
		IsAbsolute: d.IsAbsolute(),
		ASCII:      strPtrOrNil(ascii),
		Unicode:    strPtrOrNil(uni),
	}
}

func captureSuffix(t *testing.T, id string, s domainparser.Suffix) suffixSnapshot {
	t.Helper()
	ascii, err := s.ToASCII()
	if err != nil {
		t.Fatalf("case %s: suffix ToASCII() unexpected error: %v", id, err)
	}
	uni := s.ToUnicode()
	return suffixSnapshot{
		Value:          strPtrOrNil(s.Domain()),
		ToString:       s.String(),
		Count:          s.Count(),
		IsKnown:        s.IsKnown(),
		IsPublicSuffix: s.IsPublicSuffix(),
		IsICANN:        s.IsICANN(),
		IsPrivate:      s.IsPrivate(),
		IsIANA:         s.IsIANA(),
		IsAbsolute:     s.IsAbsolute(),
		ASCII:          strPtrOrNil(ascii.Domain()),
		Unicode:        strPtrOrNil(uni.Domain()),
	}
}

func captureResolved(t *testing.T, id string, r domainparser.ResolvedDomain) resolvedSnapshot {
	t.Helper()
	ascii, err := r.ToASCII()
	if err != nil {
		t.Fatalf("case %s: resolved ToASCII() unexpected error: %v", id, err)
	}
	uni := r.ToUnicode()
	return resolvedSnapshot{
		Value:             strPtrOrNil(r.Domain()),
		ToString:          r.String(),
		Count:             r.Count(),
		IsAbsolute:        r.IsAbsolute(),
		Domain:            strPtrOrNil(r.Domain()),
		RegistrableDomain: strPtrOrNil(r.RegistrableDomain()),
		SecondLevelDomain: strPtrOrNil(r.SecondLevelDomain()),
		SubDomain:         strPtrOrNil(r.SubDomain()),
		Suffix:            captureSuffix(t, id, r.Suffix()),
		ASCII:             strPtrOrNil(ascii.Domain()),
		Unicode:           strPtrOrNil(uni.Domain()),
	}
}

func assertErrorMatches(t *testing.T, id string, err error, out fixtureOut) {
	t.Helper()
	if err == nil {
		t.Fatalf("case %s: expected error %q, got nil", id, out.Error)
	}
	var want error
	switch out.Error {
	case "SyntaxError":
		want = domainparser.ErrSyntax
	case "UnableToResolveDomain":
		want = domainparser.ErrUnableToResolve
	case "UnableToLoadResource":
		want = domainparser.ErrUnableToLoadResource
	case "UnableToLoadPublicSuffixList":
		want = domainparser.ErrUnableToLoadPublicSuffixList
	case "UnableToLoadTopLevelDomainList":
		want = domainparser.ErrUnableToLoadTopLevelDomainList
	default:
		t.Fatalf("case %s: unknown expected error type %q", id, out.Error)
	}
	if !errors.Is(err, want) {
		t.Fatalf("case %s: got error %v, want %q (%v)", id, err, out.Error, want)
	}
	if out.Domain != nil {
		var re *domainparser.ResolveError
		if errors.As(err, &re) {
			if re.Domain.String() != *out.Domain {
				t.Errorf("case %s: ResolveError domain = %q, want %q", id, re.Domain.String(), *out.Domain)
			}
		}
	}
	if out.StatusCode != nil {
		var le *domainparser.LoadError
		if errors.As(err, &le) {
			if le.StatusCode != *out.StatusCode {
				t.Errorf("case %s: LoadError status = %d, want %d", id, le.StatusCode, *out.StatusCode)
			}
		}
	}
	if out.IDNAErrors != nil {
		var se *domainparser.SyntaxError
		if !errors.As(err, &se) || se.IDNAInfo == nil {
			t.Fatalf("case %s: expected *SyntaxError with IDNAInfo, got %T (%v)", id, err, err)
		}
		if se.IDNAInfo.Errors() != *out.IDNAErrors {
			t.Errorf("case %s: IDNAInfo.Errors() = %d, want %d", id, se.IDNAInfo.Errors(), *out.IDNAErrors)
		}
		if len(se.IDNAInfo.ErrorList()) == 0 {
			t.Errorf("case %s: expected non-empty IDNAInfo.ErrorList()", id)
		}
		for bit := uint32(1); bit != 0; bit <<= 1 {
			if *out.IDNAErrors&bit != 0 {
				if desc, ok := se.IDNAInfo.Error(bit); !ok || desc == "" {
					t.Errorf("case %s: IDNAInfo.Error(%d) = (%q, %v), want non-empty description", id, bit, desc, ok)
				}
			}
		}
	}
}

func parseDomainByMode(mode string, val *string, allowIPv4 bool) (domainparser.Domain, error) {
	if val == nil {
		if mode == "idna2003" {
			d := domainparser.NullDomainIDNA2003()
			return d, nil
		}
		return domainparser.NullDomain(), nil
	}
	if allowIPv4 {
		if mode == "idna2003" {
			return domainparser.RegisteredNameFromIDNA2003(*val)
		}
		return domainparser.RegisteredNameFromIDNA2008(*val)
	}
	if mode == "idna2003" {
		return domainparser.DomainFromIDNA2003(*val)
	}
	return domainparser.DomainFromIDNA2008(*val)
}

func TestConformanceDomain(t *testing.T) {
	f := loadFixtureGroup(t, "domain.json")
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			switch c.Fn {
			case "domain.inspect", "registered_name.inspect":
				var in struct {
					Mode  string  `json:"mode"`
					Value *string `json:"value"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				d, err := parseDomainByMode(in.Mode, in.Value, c.Fn == "registered_name.inspect")
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want domainSnapshot
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got := captureDomain(t, c.ID, d)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %s:\ngot:  %+v\nwant: %+v", c.ID, got, want)
				}

			case "domain.labels_and_keys":
				var in struct {
					Value        string `json:"value"`
					QueryLabel   string `json:"query_label"`
					MissingLabel string `json:"missing_label"`
					Indices      []int  `json:"indices"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				d, err := domainparser.DomainFromIDNA2008(in.Value)
				if err != nil {
					t.Fatalf("case %s: parse: %v", c.ID, err)
				}
				var want struct {
					Labels      []string           `json:"labels"`
					AllKeys     []int              `json:"all_keys"`
					QueryKeys   []int              `json:"query_keys"`
					MissingKeys []int              `json:"missing_keys"`
					ByIndex     map[string]*string `json:"by_index"`
				}
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				if !reflect.DeepEqual(d.Labels(), want.Labels) {
					t.Errorf("case %s: labels = %v, want %v", c.ID, d.Labels(), want.Labels)
				}
				if !reflect.DeepEqual(d.Keys(nil), want.AllKeys) {
					t.Errorf("case %s: all_keys = %v, want %v", c.ID, d.Keys(nil), want.AllKeys)
				}
				if !reflect.DeepEqual(d.Keys(&in.QueryLabel), want.QueryKeys) {
					t.Errorf("case %s: query_keys = %v, want %v", c.ID, d.Keys(&in.QueryLabel), want.QueryKeys)
				}
				if !reflect.DeepEqual(d.Keys(&in.MissingLabel), want.MissingKeys) {
					t.Errorf("case %s: missing_keys = %v, want %v", c.ID, d.Keys(&in.MissingLabel), want.MissingKeys)
				}
				for _, idx := range in.Indices {
					lbl, ok := d.Label(idx)
					wantPtr := want.ByIndex[strconv.Itoa(idx)]
					if wantPtr == nil {
						if ok {
							t.Errorf("case %s: label(%d) = %q, want null", c.ID, idx, lbl)
						}
					} else if !ok || lbl != *wantPtr {
						t.Errorf("case %s: label(%d) = (%q, %v), want %q", c.ID, idx, lbl, ok, *wantPtr)
					}
				}

			case "domain.mutate":
				var in struct {
					Value  *string `json:"value"`
					Op     string  `json:"op"`
					Arg    *string `json:"arg"`
					Key    int     `json:"key"`
					Keys   []int   `json:"keys"`
					Offset int     `json:"offset"`
					Length *int    `json:"length"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				d, err := parseDomainByMode("idna2008", in.Value, false)
				if err != nil {
					t.Fatalf("case %s: initial parse: %v", c.ID, err)
				}
				var res domainparser.Domain
				switch in.Op {
				case "prepend":
					if in.Arg == nil {
						res, err = d.PrependDomain(domainparser.NullDomain())
					} else {
						res, err = d.Prepend(*in.Arg)
					}
				case "append":
					if in.Arg == nil {
						res, err = d.AppendDomain(domainparser.NullDomain())
					} else {
						res, err = d.Append(*in.Arg)
					}
				case "with_label":
					if in.Arg == nil {
						res, err = d.WithLabel(in.Key, "")
					} else {
						res, err = d.WithLabel(in.Key, *in.Arg)
					}
				case "without_label":
					res, err = d.WithoutLabel(in.Keys...)
				case "slice":
					res, err = d.Slice(in.Offset, in.Length)
				case "clear":
					res = d.Clear()
				case "with_root_label":
					res, err = d.WithRootLabel()
				case "without_root_label":
					res = d.WithoutRootLabel()
				default:
					t.Fatalf("case %s: unknown op %q", c.ID, in.Op)
				}
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want domainSnapshot
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got := captureDomain(t, c.ID, res)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %s:\ngot:  %+v\nwant: %+v", c.ID, got, want)
				}

			case "domain.when":
				var in struct {
					Value     string `json:"value"`
					Condition bool   `json:"condition"`
					OnSuccess string `json:"on_success"`
					OnFail    string `json:"on_fail"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				d, err := domainparser.DomainFromIDNA2008(in.Value)
				if err != nil {
					t.Fatalf("case %s: parse: %v", c.ID, err)
				}
				applyNamed := func(name string) func(domainparser.Domain) (domainparser.Domain, error) {
					switch name {
					case "with_root_label":
						return func(x domainparser.Domain) (domainparser.Domain, error) { return x.WithRootLabel() }
					case "without_root_label":
						return func(x domainparser.Domain) (domainparser.Domain, error) { return x.WithoutRootLabel(), nil }
					case "clear":
						return func(x domainparser.Domain) (domainparser.Domain, error) { return x.Clear(), nil }
					default:
						return nil
					}
				}
				res, err := d.When(in.Condition, applyNamed(in.OnSuccess), applyNamed(in.OnFail))
				if err != nil {
					t.Fatalf("case %s: When error: %v", c.ID, err)
				}
				var want domainSnapshot
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got := captureDomain(t, c.ID, res)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %s:\ngot:  %+v\nwant: %+v", c.ID, got, want)
				}
			default:
				t.Fatalf("case %s: unsupported fn %q", c.ID, c.Fn)
			}
		})
	}
}

func TestConformanceIDNA(t *testing.T) {
	f := loadFixtureGroup(t, "idna.json")
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			var in struct {
				Domain string `json:"domain"`
				Mode   string `json:"mode"`
			}
			if err := json.Unmarshal(c.In, &in); err != nil {
				t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
			}
			mode := domainparser.IDNA2008
			if in.Mode == "idna2003" {
				mode = domainparser.IDNA2003
			}
			switch c.Fn {
			case "idna.to_ascii":
				info, err := domainparser.IDNAToASCII(in.Domain, mode)
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want struct {
					Result                  string `json:"result"`
					IsTransitionalDifferent bool   `json:"is_transitional_different"`
					Errors                  uint32 `json:"errors"`
				}
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				if info.Result() != want.Result || info.IsTransitionalDifferent() != want.IsTransitionalDifferent || info.Errors() != want.Errors {
					t.Fatalf("case %s: got (%q, trans=%v, err=%d), want (%q, trans=%v, err=%d)",
						c.ID, info.Result(), info.IsTransitionalDifferent(), info.Errors(),
						want.Result, want.IsTransitionalDifferent, want.Errors)
				}

			case "idna.to_unicode":
				info := domainparser.IDNAToUnicode(in.Domain, mode)
				var want struct {
					Result string `json:"result"`
					Errors uint32 `json:"errors"`
				}
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				if info.Result() != want.Result || info.Errors() != want.Errors {
					t.Fatalf("case %s: got (%q, err=%d), want (%q, err=%d)",
						c.ID, info.Result(), info.Errors(), want.Result, want.Errors)
				}
			default:
				t.Fatalf("case %s: unsupported fn %q", c.ID, c.Fn)
			}
		})
	}
}

func makeSuffix(kind string, val *string) (domainparser.Suffix, error) {
	if val == nil {
		switch kind {
		case "icann":
			return domainparser.SuffixFromICANNWithDomain(domainparser.NullDomain())
		case "private":
			return domainparser.SuffixFromPrivateWithDomain(domainparser.NullDomain())
		case "iana":
			return domainparser.SuffixFromIANAWithDomain(domainparser.NullDomain())
		default:
			return domainparser.NullSuffix(), nil
		}
	}
	switch kind {
	case "icann":
		return domainparser.SuffixFromICANN(*val)
	case "private":
		return domainparser.SuffixFromPrivate(*val)
	case "iana":
		return domainparser.SuffixFromIANA(*val)
	default:
		return domainparser.SuffixFromUnknown(*val)
	}
}

func TestConformanceSuffix(t *testing.T) {
	f := loadFixtureGroup(t, "suffix.json")
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			switch c.Fn {
			case "suffix.inspect":
				var in struct {
					Kind  string  `json:"kind"`
					Value *string `json:"value"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				s, err := makeSuffix(in.Kind, in.Value)
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want suffixSnapshot
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got := captureSuffix(t, c.ID, s)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %s:\ngot:  %+v\nwant: %+v", c.ID, got, want)
				}

			case "suffix.normalize":
				var in struct {
					Kind   string `json:"kind"`
					Suffix string `json:"suffix"`
					Domain string `json:"domain"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				s, err := makeSuffix(in.Kind, &in.Suffix)
				if err != nil {
					t.Fatalf("case %s: makeSuffix: %v", c.ID, err)
				}
				d, err := domainparser.DomainFromIDNA2008(in.Domain)
				if err != nil {
					t.Fatalf("case %s: parse domain: %v", c.ID, err)
				}
				norm, err := s.Normalize(d)
				if err != nil {
					t.Fatalf("case %s: Normalize: %v", c.ID, err)
				}
				var want suffixSnapshot
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got := captureSuffix(t, c.ID, norm)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %s:\ngot:  %+v\nwant: %+v", c.ID, got, want)
				}
			default:
				t.Fatalf("case %s: unsupported fn %q", c.ID, c.Fn)
			}
		})
	}
}

func makeResolved(kind string, domainStr *string, suffixLen int) (domainparser.ResolvedDomain, error) {
	d, err := parseDomainByMode("idna2008", domainStr, true)
	if err != nil {
		return domainparser.ResolvedDomain{}, err
	}
	switch kind {
	case "icann":
		return domainparser.ResolvedDomainFromICANN(d, suffixLen)
	case "private":
		return domainparser.ResolvedDomainFromPrivate(d, suffixLen)
	case "iana":
		return domainparser.ResolvedDomainFromIANA(d)
	default:
		return domainparser.ResolvedDomainFromUnknown(d, suffixLen)
	}
}

func TestConformanceResolved(t *testing.T) {
	f := loadFixtureGroup(t, "resolved.json")
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			switch c.Fn {
			case "resolved.from":
				var in struct {
					Kind         string  `json:"kind"`
					Domain       *string `json:"domain"`
					SuffixLength int     `json:"suffix_length"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				r, err := makeResolved(in.Kind, in.Domain, in.SuffixLength)
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want resolvedSnapshot
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got := captureResolved(t, c.ID, r)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %s:\ngot:  %+v\nwant: %+v", c.ID, got, want)
				}

			case "resolved.mutate":
				var in struct {
					Kind         string  `json:"kind"`
					Domain       *string `json:"domain"`
					SuffixLength int     `json:"suffix_length"`
					Op           string  `json:"op"`
					SuffixKind   string  `json:"suffix_kind"`
					Arg          *string `json:"arg"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				base, err := makeResolved(in.Kind, in.Domain, in.SuffixLength)
				if err != nil {
					t.Fatalf("case %s: initial makeResolved: %v", c.ID, err)
				}
				var res domainparser.ResolvedDomain
				switch in.Op {
				case "with_root_label":
					res, err = base.WithRootLabel()
				case "without_root_label":
					res, err = base.WithoutRootLabel()
				case "with_suffix":
					if in.Arg == nil {
						res, err = base.WithoutSuffix()
					} else {
						suf, serr := makeSuffix(in.SuffixKind, in.Arg)
						if serr != nil {
							err = serr
						} else {
							res, err = base.WithSuffix(suf)
						}
					}
				case "with_subdomain":
					if in.Arg == nil {
						res, err = base.WithoutSubDomain()
					} else {
						res, err = base.WithSubDomain(*in.Arg)
					}
				case "with_sld":
					if in.Arg == nil {
						res, err = base.WithSecondLevelDomain("")
					} else {
						res, err = base.WithSecondLevelDomain(*in.Arg)
					}
				default:
					t.Fatalf("case %s: unknown op %q", c.ID, in.Op)
				}
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want resolvedSnapshot
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got := captureResolved(t, c.ID, res)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %s:\ngot:  %+v\nwant: %+v", c.ID, got, want)
				}
			default:
				t.Fatalf("case %s: unsupported fn %q", c.ID, c.Fn)
			}
		})
	}
}

func TestConformanceRules(t *testing.T) {
	rules, err := domainparser.BundledRules()
	if err != nil {
		t.Fatal(err)
	}
	f := loadFixtureGroup(t, "rules.json")
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			switch c.Fn {
			case "rules.resolve":
				var in struct {
					Method string  `json:"method"`
					Host   *string `json:"host"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				var (
					res domainparser.ResolvedDomain
					err error
				)
				switch in.Method {
				case "resolve":
					if in.Host == nil {
						res = rules.ResolveDomain(domainparser.NullDomain())
					} else {
						res = rules.Resolve(*in.Host)
					}
				case "getCookieDomain":
					if in.Host == nil {
						res, err = rules.GetCookieDomainFor(domainparser.NullDomain())
					} else {
						res, err = rules.GetCookieDomain(*in.Host)
					}
				case "getICANNDomain":
					if in.Host == nil {
						res, err = rules.GetICANNDomainFor(domainparser.NullDomain())
					} else {
						res, err = rules.GetICANNDomain(*in.Host)
					}
				case "getPrivateDomain":
					if in.Host == nil {
						res, err = rules.GetPrivateDomainFor(domainparser.NullDomain())
					} else {
						res, err = rules.GetPrivateDomain(*in.Host)
					}
				default:
					t.Fatalf("case %s: unknown method %q", c.ID, in.Method)
				}
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want resolvedSnapshot
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got := captureResolved(t, c.ID, res)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %s:\ngot:  %+v\nwant: %+v", c.ID, got, want)
				}

			case "rules.from_string":
				var in struct {
					Content string   `json:"content"`
					Hosts   []string `json:"hosts"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				custom, err := domainparser.RulesFromString(in.Content)
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want struct {
					Resolved map[string]resolvedSnapshot `json:"resolved"`
				}
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				for _, h := range in.Hosts {
					got := captureResolved(t, c.ID, custom.Resolve(h))
					if !reflect.DeepEqual(got, want.Resolved[h]) {
						t.Fatalf("case %s host %q:\ngot:  %+v\nwant: %+v", c.ID, h, got, want.Resolved[h])
					}
				}

			case "rules.from_path":
				var in struct {
					Path string `json:"path"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				_, err := domainparser.RulesFromFile(in.Path)
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
			default:
				t.Fatalf("case %s: unsupported fn %q", c.ID, c.Fn)
			}
		})
	}
}

func TestConformanceTopLevelDomains(t *testing.T) {
	tlds, err := domainparser.BundledTopLevelDomains()
	if err != nil {
		t.Fatal(err)
	}
	f := loadFixtureGroup(t, "tlds.json")
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			switch c.Fn {
			case "tlds.from_string":
				var in struct {
					Content string `json:"content"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				parsed, err := domainparser.TopLevelDomainsFromString(in.Content)
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want struct {
					Version     string   `json:"version"`
					LastUpdated string   `json:"last_updated"`
					Count       int      `json:"count"`
					IsEmpty     bool     `json:"is_empty"`
					Items       []string `json:"items"`
				}
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				wantTime, err := time.Parse(time.RFC3339, want.LastUpdated)
				if err != nil {
					t.Fatalf("case %s: parse want time: %v", c.ID, err)
				}
				if parsed.Version() != want.Version ||
					!parsed.LastUpdated().Equal(wantTime) ||
					parsed.Count() != want.Count ||
					parsed.IsEmpty() != want.IsEmpty ||
					!reflect.DeepEqual(parsed.All(), want.Items) {
					t.Fatalf("case %s: got (ver=%q ts=%v count=%d empty=%v items=%v), want (%q %v %d %v %v)",
						c.ID, parsed.Version(), parsed.LastUpdated(), parsed.Count(), parsed.IsEmpty(), parsed.All(),
						want.Version, wantTime, want.Count, want.IsEmpty, want.Items)
				}

			case "tlds.from_path":
				var in struct {
					Path string `json:"path"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				_, err := domainparser.TopLevelDomainsFromFile(in.Path)
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}

			case "tlds.resolve":
				var in struct {
					Method string  `json:"method"`
					Host   *string `json:"host"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				var (
					res domainparser.ResolvedDomain
					err error
				)
				switch in.Method {
				case "resolve":
					if in.Host == nil {
						res = tlds.ResolveDomain(domainparser.NullDomain())
					} else {
						res = tlds.Resolve(*in.Host)
					}
				case "getIANADomain":
					if in.Host == nil {
						res, err = tlds.GetIANADomainFor(domainparser.NullDomain())
					} else {
						res, err = tlds.GetIANADomain(*in.Host)
					}
				default:
					t.Fatalf("case %s: unknown method %q", c.ID, in.Method)
				}
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: unexpected error: %v", c.ID, err)
				}
				var want resolvedSnapshot
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got := captureResolved(t, c.ID, res)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %s:\ngot:  %+v\nwant: %+v", c.ID, got, want)
				}
			default:
				t.Fatalf("case %s: unsupported fn %q", c.ID, c.Fn)
			}
		})
	}
}

type stubHTTPDoer struct {
	status int
	body   string
	calls  int
}

func (s *stubHTTPDoer) Do(_ *http.Request) (*http.Response, error) {
	s.calls++
	return &http.Response{
		StatusCode: s.status,
		Body:       io.NopCloser(strings.NewReader(s.body)),
		Header:     make(http.Header),
	}, nil
}

func TestConformanceStorage(t *testing.T) {
	f := loadFixtureGroup(t, "storage.json")
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			switch c.Fn {
			case "storage.uris":
				var want struct {
					PSL string `json:"public_suffix_list_uri"`
					TLD string `json:"top_level_domain_list_uri"`
				}
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				if domainparser.PublicSuffixListURI != want.PSL || domainparser.TopLevelDomainListURI != want.TLD {
					t.Fatalf("case %s: URIs = (%q, %q), want (%q, %q)",
						c.ID, domainparser.PublicSuffixListURI, domainparser.TopLevelDomainListURI, want.PSL, want.TLD)
				}

			case "storage.rules_flow":
				var in struct {
					URI    string `json:"uri"`
					Status int    `json:"status"`
					Body   string `json:"body"`
					Host   string `json:"host"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				stub := &stubHTTPDoer{status: in.Status, body: in.Body}
				cache := newMemoryCache()
				factory := domainparser.NewStorageFactory(
					cache,
					domainparser.WithHTTPClient(stub),
					domainparser.WithClientRequirePrivateSection(false),
				)
				storage := factory.CreatePublicSuffixListStorage("pdp_", time.Hour)

				ctx := context.Background()
				first, err := storage.Get(ctx, in.URI)
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: first Get: %v", c.ID, err)
				}
				second, err := storage.Get(ctx, in.URI)
				if err != nil {
					t.Fatalf("case %s: second Get: %v", c.ID, err)
				}
				if err := storage.Delete(ctx, in.URI); err != nil {
					t.Fatalf("case %s: Delete: %v", c.ID, err)
				}
				third, err := storage.Get(ctx, in.URI)
				if err != nil {
					t.Fatalf("case %s: third Get: %v", c.ID, err)
				}
				var want struct {
					HTTPCalls     int              `json:"http_calls"`
					Resolved      resolvedSnapshot `json:"resolved"`
					SecondMatches bool             `json:"second_matches"`
					ThirdMatches  bool             `json:"third_matches"`
				}
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got1 := captureResolved(t, c.ID, first.Resolve(in.Host))
				got2 := captureResolved(t, c.ID, second.Resolve(in.Host))
				got3 := captureResolved(t, c.ID, third.Resolve(in.Host))
				if stub.calls != want.HTTPCalls ||
					!reflect.DeepEqual(got1, want.Resolved) ||
					reflect.DeepEqual(got1, got2) != want.SecondMatches ||
					reflect.DeepEqual(got1, got3) != want.ThirdMatches {
					t.Fatalf("case %s: calls=%d (want %d), got1=%+v", c.ID, stub.calls, want.HTTPCalls, got1)
				}

			case "storage.tlds_flow":
				var in struct {
					URI    string `json:"uri"`
					Status int    `json:"status"`
					Body   string `json:"body"`
					Host   string `json:"host"`
				}
				if err := json.Unmarshal(c.In, &in); err != nil {
					t.Fatalf("case %s: unmarshal in: %v", c.ID, err)
				}
				stub := &stubHTTPDoer{status: in.Status, body: in.Body}
				cache := newMemoryCache()
				factory := domainparser.NewStorageFactory(
					cache,
					domainparser.WithHTTPClient(stub),
					domainparser.WithClientRequirePrivateSection(false),
				)
				storage := factory.CreateTopLevelDomainListStorage("pdp_", time.Hour)

				ctx := context.Background()
				first, err := storage.Get(ctx, in.URI)
				if c.Out.Error != "" {
					assertErrorMatches(t, c.ID, err, c.Out)
					return
				}
				if err != nil {
					t.Fatalf("case %s: first Get: %v", c.ID, err)
				}
				second, err := storage.Get(ctx, in.URI)
				if err != nil {
					t.Fatalf("case %s: second Get: %v", c.ID, err)
				}
				if err := storage.Delete(ctx, in.URI); err != nil {
					t.Fatalf("case %s: Delete: %v", c.ID, err)
				}
				third, err := storage.Get(ctx, in.URI)
				if err != nil {
					t.Fatalf("case %s: third Get: %v", c.ID, err)
				}
				var want struct {
					HTTPCalls     int              `json:"http_calls"`
					Resolved      resolvedSnapshot `json:"resolved"`
					SecondMatches bool             `json:"second_matches"`
					ThirdMatches  bool             `json:"third_matches"`
				}
				if err := json.Unmarshal(c.Out.OK, &want); err != nil {
					t.Fatalf("case %s: unmarshal ok: %v", c.ID, err)
				}
				got1 := captureResolved(t, c.ID, first.Resolve(in.Host))
				got2 := captureResolved(t, c.ID, second.Resolve(in.Host))
				got3 := captureResolved(t, c.ID, third.Resolve(in.Host))
				if stub.calls != want.HTTPCalls ||
					!reflect.DeepEqual(got1, want.Resolved) ||
					reflect.DeepEqual(got1, got2) != want.SecondMatches ||
					reflect.DeepEqual(got1, got3) != want.ThirdMatches {
					t.Fatalf("case %s: calls=%d (want %d), got1=%+v", c.ID, stub.calls, want.HTTPCalls, got1)
				}
			default:
				t.Fatalf("case %s: unsupported fn %q", c.ID, c.Fn)
			}
		})
	}
}
