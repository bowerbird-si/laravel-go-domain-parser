package domainparser_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

func TestDomainFromIDNA2008BasicAndLabels(t *testing.T) {
	d, err := domainparser.DomainFromIDNA2008("www.ULB.Ac.Be")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.String() != "www.ulb.ac.be" {
		t.Fatalf("got %q, want www.ulb.ac.be", d.String())
	}
	if !d.IsASCII() {
		t.Fatal("expected IsASCII true")
	}
	if d.Count() != 4 {
		t.Fatalf("count = %d, want 4", d.Count())
	}
	wantLabels := []string{"be", "ac", "ulb", "www"}
	gotLabels := d.Labels()
	if len(gotLabels) != len(wantLabels) {
		t.Fatalf("labels = %v, want %v", gotLabels, wantLabels)
	}
	for i := range wantLabels {
		if gotLabels[i] != wantLabels[i] {
			t.Fatalf("label[%d] = %q, want %q", i, gotLabels[i], wantLabels[i])
		}
	}
	if lbl, ok := d.Label(0); !ok || lbl != "be" {
		t.Fatalf("Label(0) = (%q, %v), want (be, true)", lbl, ok)
	}
	if lbl, ok := d.Label(-1); !ok || lbl != "www" {
		t.Fatalf("Label(-1) = (%q, %v), want (www, true)", lbl, ok)
	}
	if _, ok := d.Label(23); ok {
		t.Fatal("expected Label(23) false")
	}
	if _, ok := d.Label(-23); ok {
		t.Fatal("expected Label(-23) false")
	}

	b, err := json.Marshal(d)
	if err != nil || string(b) != `"www.ulb.ac.be"` {
		t.Fatalf("json = %s, err = %v", b, err)
	}
}

func TestDomainNullAndEmpty(t *testing.T) {
	nullDom := domainparser.NullDomain()
	if !nullDom.IsNull() || nullDom.Count() != 0 || nullDom.String() != "" {
		t.Fatalf("unexpected null domain: %+v", nullDom)
	}
	if _, ok := nullDom.Value(); ok {
		t.Fatal("expected null Value() ok=false")
	}
	if b, _ := json.Marshal(nullDom); string(b) != "null" {
		t.Fatalf("null json = %s", b)
	}

	emptyDom, err := domainparser.DomainFromIDNA2008("")
	if err != nil {
		t.Fatalf("unexpected error for empty string: %v", err)
	}
	if emptyDom.IsNull() || emptyDom.Count() != 1 || !emptyDom.IsAbsolute() {
		t.Fatalf("unexpected empty domain: null=%v count=%d abs=%v", emptyDom.IsNull(), emptyDom.Count(), emptyDom.IsAbsolute())
	}
	if v, ok := emptyDom.Value(); !ok || v != "" {
		t.Fatalf("empty Value() = (%q, %v)", v, ok)
	}
	if b, _ := json.Marshal(emptyDom); string(b) != `""` {
		t.Fatalf("empty json = %s", b)
	}
}

func TestDomainIDNA2008VsIDNA2003(t *testing.T) {
	d2008, err := domainparser.DomainFromIDNA2008("faß.de")
	if err != nil {
		t.Fatalf("IDNA2008 faß.de error: %v", err)
	}
	if d2008.String() != "faß.de" || d2008.IsASCII() {
		t.Fatalf("IDNA2008 got %q ascii=%v", d2008.String(), d2008.IsASCII())
	}
	ascii2008, err := d2008.ToASCII()
	if err != nil || ascii2008.String() != "xn--fa-hia.de" {
		t.Fatalf("IDNA2008 ToASCII = %q err=%v", ascii2008.String(), err)
	}

	d2003, err := domainparser.DomainFromIDNA2003("faß.de")
	if err != nil {
		t.Fatalf("IDNA2003 faß.de error: %v", err)
	}
	if d2003.String() != "fass.de" || !d2003.IsASCII() {
		t.Fatalf("IDNA2003 got %q ascii=%v", d2003.String(), d2003.IsASCII())
	}
}

func TestDomainUnicodeAndPercentEncoded(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		ascii   string
		unicode string
	}{
		{"www.xn--85x722f.xn--55qx5d.cn", "www.xn--85x722f.xn--55qx5d.cn", "www.xn--85x722f.xn--55qx5d.cn", "www.食狮.公司.cn"},
		{"www.食狮.公司.cn", "www.食狮.公司.cn", "www.xn--85x722f.xn--55qx5d.cn", "www.食狮.公司.cn"},
		{"b%C3%A9b%C3%A9.be", "bébé.be", "xn--bb-bjab.be", "bébé.be"},
	}
	for _, tc := range cases {
		d, err := domainparser.DomainFromIDNA2008(tc.in)
		if err != nil {
			t.Fatalf("DomainFromIDNA2008(%q) error: %v", tc.in, err)
		}
		if d.String() != tc.want {
			t.Errorf("DomainFromIDNA2008(%q) = %q, want %q", tc.in, d.String(), tc.want)
		}
		a, err := d.ToASCII()
		if err != nil {
			t.Fatalf("ToASCII(%q) error: %v", tc.in, err)
		}
		if a.String() != tc.ascii {
			t.Errorf("ToASCII(%q) = %q, want %q", tc.in, a.String(), tc.ascii)
		}
		if u := d.ToUnicode(); u.String() != tc.unicode {
			t.Errorf("ToUnicode(%q) = %q, want %q", tc.in, u.String(), tc.unicode)
		}
	}
}

func TestDomainInvalidInputs(t *testing.T) {
	invalid := []struct {
		name string
		in   string
		want error
	}{
		{"invalid IDN digit", "a⒈com", domainparser.ErrSyntax},
		{"fullwidth percent", "％００.com", domainparser.ErrSyntax},
		{"percent-encoded fullwidth", "%ef%bc%85%ef%bc%94%ef%bc%91.com", domainparser.ErrSyntax},
		{"IPv4", "192.168.1.2", domainparser.ErrUnsupportedType},
		{"IPv6 bracketed", "[::1]", domainparser.ErrInvalidCharacters},
		{"URI slash", "local.ho/st", domainparser.ErrInvalidCharacters},
		{"space", "re view.com", domainparser.ErrInvalidCharacters},
		{"trailing hyphen IDN", "www.fußball.com-", domainparser.ErrSyntax},
		{"label too long", strings.Repeat("a", 64) + ".com", domainparser.ErrSyntax},
		{"leading dot", ".example.com", domainparser.ErrSyntax},
		{"double dot", "a..example.com", domainparser.ErrSyntax},
		{"domain too long", strings.Repeat("a.", 128) + "com", domainparser.ErrSyntax},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := domainparser.DomainFromIDNA2008(tc.in)
			if err == nil {
				t.Fatalf("expected error for %q", tc.in)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error for %q = %v, want errors.Is(%v)", tc.in, err, tc.want)
			}
			if !errors.Is(err, domainparser.ErrCannotProcessHost) {
				t.Fatalf("error %v does not match ErrCannotProcessHost", err)
			}
		})
	}
}

func TestDomainMutations(t *testing.T) {
	base, err := domainparser.DomainFromIDNA2008("www.example.com")
	if err != nil {
		t.Fatal(err)
	}

	got, err := base.WithLabel(2, "shop")
	if err != nil || got.String() != "shop.example.com" {
		t.Fatalf("WithLabel(2, shop) = %q, err=%v", got.String(), err)
	}
	got, err = base.WithLabel(-1, "www.shop")
	if err != nil || got.String() != "www.shop.example.com" {
		t.Fatalf("WithLabel(-1, www.shop) = %q, err=%v", got.String(), err)
	}
	got, err = base.WithLabel(2, "рф")
	if err != nil || got.String() != "xn--p1ai.example.com" {
		t.Fatalf("WithLabel(2, рф) = %q, err=%v", got.String(), err)
	}
	got, err = base.Prepend("master")
	if err != nil || got.String() != "master.www.example.com" {
		t.Fatalf("Prepend = %q, err=%v", got.String(), err)
	}
	got, err = base.Append("net")
	if err != nil || got.String() != "www.example.com.net" {
		t.Fatalf("Append = %q, err=%v", got.String(), err)
	}
	got, err = base.WithoutLabel(0, -1)
	if err != nil || got.String() != "example" {
		t.Fatalf("WithoutLabel(0, -1) = %q, err=%v", got.String(), err)
	}
	abs, err := base.WithRootLabel()
	if err != nil || !abs.IsAbsolute() || abs.String() != "www.example.com." {
		t.Fatalf("WithRootLabel = %q, abs=%v, err=%v", abs.String(), abs.IsAbsolute(), err)
	}
	if rel := abs.WithoutRootLabel(); rel.IsAbsolute() || rel.String() != "www.example.com" {
		t.Fatalf("WithoutRootLabel = %q", rel.String())
	}

	one := 1
	sliced, err := base.Slice(0, &one)
	if err != nil || sliced.String() != "com" {
		t.Fatalf("Slice(0, 1) = %q, err=%v", sliced.String(), err)
	}
	if _, err := base.Slice(10, nil); !errors.Is(err, domainparser.ErrInvalidLabelKey) {
		t.Fatalf("Slice(10) err = %v, want ErrInvalidLabelKey", err)
	}
	if _, err := base.WithLabel(-10, "x"); !errors.Is(err, domainparser.ErrInvalidLabelKey) {
		t.Fatalf("WithLabel(-10) err = %v, want ErrInvalidLabelKey", err)
	}
	if _, err := base.WithoutLabel(-10); !errors.Is(err, domainparser.ErrInvalidLabelKey) {
		t.Fatalf("WithoutLabel(-10) err = %v, want ErrInvalidLabelKey", err)
	}

	keys := base.Keys(nil)
	if len(keys) != 3 || keys[0] != 0 || keys[2] != 2 {
		t.Fatalf("Keys(nil) = %v", keys)
	}
	com := "com"
	if k := base.Keys(&com); len(k) != 1 || k[0] != 0 {
		t.Fatalf("Keys(com) = %v", k)
	}
}
