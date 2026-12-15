package laraveldomainparser

import (
	"cmp"
	"context"
	"reflect"

	"go.laravel.com/validation"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

// ValidationMode selects which suffix policy ValidDomain enforces.
type ValidationMode uint8

const (
	// ModeKnownSuffix requires a resolvable domain whose suffix is known in the PSL
	// (either ICANN or PRIVATE section). This is the zero-value default.
	ModeKnownSuffix ValidationMode = iota
	// ModeICANNOnly requires a resolvable domain whose suffix is in the PSL ICANN section.
	ModeICANNOnly
	// ModePrivateOnly requires a resolvable domain whose suffix is in the PSL PRIVATE section.
	ModePrivateOnly
	// ModeIANAOnly requires a resolvable domain whose TLD is in the IANA Root Zone TLD list.
	ModeIANAOnly
	// ModeCookieDomain accepts any syntactically valid resolvable domain (>= 2 labels),
	// including unknown TLDs (matching PHP Rules::getCookieDomain).
	ModeCookieDomain
)

// ValidDomain is a Laravel for Go validation.Rule that verifies a field contains a valid,
// resolvable domain name under the configured suffix policy.
//
// The zero value is ready to use and enforces ModeKnownSuffix with IDNA2008 and rejects
// trailing root dots:
//
//	rule.Field(&form.Host, rule.Required, laraveldomainparser.ValidDomain{})
//
// Missing, nil, or empty string values pass validation; pair with rule.Required when mandatory.
type ValidDomain struct {
	mode          ValidationMode
	allowAbsolute bool
	idnaMode      domainparser.IDNAMode
	message       string
	rules         *domainparser.Rules
	tlds          *domainparser.TopLevelDomains
}

// KnownSuffix requires a suffix present in either the ICANN or PRIVATE PSL section (default).
func (r ValidDomain) KnownSuffix() ValidDomain {
	r.mode = ModeKnownSuffix
	return r
}

// ICANNOnly requires a suffix present in the PSL ICANN section.
func (r ValidDomain) ICANNOnly() ValidDomain {
	r.mode = ModeICANNOnly
	return r
}

// PrivateOnly requires a suffix present in the PSL PRIVATE section.
func (r ValidDomain) PrivateOnly() ValidDomain {
	r.mode = ModePrivateOnly
	return r
}

// IANAOnly requires a TLD present in the IANA Root Zone TLD list.
func (r ValidDomain) IANAOnly() ValidDomain {
	r.mode = ModeIANAOnly
	return r
}

// AllowUnknownTLD allows unknown TLDs as long as syntax is valid and the host has >= 2 labels.
func (r ValidDomain) AllowUnknownTLD() ValidDomain {
	r.mode = ModeCookieDomain
	return r
}

// AllowAbsolute permits absolute domain names with a trailing root dot (e.g. "example.com.").
func (r ValidDomain) AllowAbsolute() ValidDomain {
	r.allowAbsolute = true
	return r
}

// WithIDNA2003 switches hostname normalization to legacy IDNA2003 (transitional UTS #46).
func (r ValidDomain) WithIDNA2003() ValidDomain {
	r.idnaMode = domainparser.IDNA2003
	return r
}

// WithRules supplies an explicit *domainparser.Rules instead of resolving from the app context.
func (r ValidDomain) WithRules(rules *domainparser.Rules) ValidDomain {
	r.rules = rules
	return r
}

// WithTopLevelDomains supplies an explicit *domainparser.TopLevelDomains instead of resolving
// from the app context.
func (r ValidDomain) WithTopLevelDomains(tlds *domainparser.TopLevelDomains) ValidDomain {
	r.tlds = tlds
	return r
}

// Message overrides the failure message returned when validation fails.
func (r ValidDomain) Message(text string) ValidDomain {
	r.message = text
	return r
}

// Validate implements validation.Rule.
func (r ValidDomain) Validate(ctx context.Context, field validation.Field) error {
	if field.Value == nil {
		return nil
	}
	rv := reflect.ValueOf(field.Value)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.String {
		return r.fail(ctx)
	}
	raw := rv.String()
	if raw == "" {
		return nil
	}
	if len(raw) > domainparser.MaxRawInputBytes {
		return r.fail(ctx)
	}

	var (
		parsed domainparser.Domain
		err    error
	)
	if r.idnaMode == domainparser.IDNA2003 {
		parsed, err = domainparser.DomainFromIDNA2003(raw)
	} else {
		parsed, err = domainparser.DomainFromIDNA2008(raw)
	}
	if err != nil {
		return r.fail(ctx)
	}
	if parsed.IsAbsolute() && !r.allowAbsolute {
		return r.fail(ctx)
	}

	if r.mode == ModeIANAOnly {
		tlds, err := r.resolveTLDs(ctx)
		if err != nil || tlds == nil {
			return r.fail(ctx)
		}
		if _, err := tlds.GetIANADomainFor(parsed); err != nil {
			return r.fail(ctx)
		}
		return nil
	}

	rules, err := r.resolveRules(ctx)
	if err != nil || rules == nil {
		return r.fail(ctx)
	}

	switch r.mode {
	case ModeICANNOnly:
		if _, err := rules.GetICANNDomainFor(parsed); err != nil {
			return r.fail(ctx)
		}
	case ModePrivateOnly:
		if _, err := rules.GetPrivateDomainFor(parsed); err != nil {
			return r.fail(ctx)
		}
	case ModeCookieDomain:
		if _, err := rules.GetCookieDomainFor(parsed); err != nil {
			return r.fail(ctx)
		}
	default:
		res, err := rules.GetCookieDomainFor(parsed)
		if err != nil || !res.Suffix().IsKnown() {
			return r.fail(ctx)
		}
	}
	return nil
}

func (r ValidDomain) resolveRules(ctx context.Context) (*domainparser.Rules, error) {
	if r.rules != nil {
		return r.rules, nil
	}
	if svc := tryServiceFrom(ctx); svc != nil {
		return svc.Rules(ctx)
	}
	return domainparser.BundledRules()
}

func (r ValidDomain) resolveTLDs(ctx context.Context) (*domainparser.TopLevelDomains, error) {
	if r.tlds != nil {
		return r.tlds, nil
	}
	if svc := tryServiceFrom(ctx); svc != nil {
		return svc.TopLevelDomains(ctx)
	}
	return domainparser.BundledTopLevelDomains()
}

func (r ValidDomain) fail(ctx context.Context) error {
	defaultMsg := DefaultMessage
	if svc := tryServiceFrom(ctx); svc != nil && svc.cfg.Message != "" {
		defaultMsg = svc.cfg.Message
	}
	return &validation.Failure{
		Rule:    "domain",
		Message: cmp.Or(r.message, defaultMsg),
	}
}

func tryServiceFrom(ctx context.Context) (svc *Service) {
	if ctx == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			svc = nil
		}
	}()
	return From(ctx)
}
