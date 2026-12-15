package domainparser

// ResolvedDomain holds a domain together with its resolved public suffix, registrable domain,
// second-level domain, and subdomain (PHP: Pdp\ResolvedDomain / Pdp\ResolvedDomainName).
//
// When created by a *Rules resolver (Resolve, GetCookieDomain, GetICANNDomain, GetPrivateDomain),
// mutation methods (WithSubDomain, WithoutSubDomain, WithSecondLevelDomain, WithSuffix) re-resolve
// the mutated hostname against the originating *Rules so a mutation cannot silently produce a bare
// suffix or stale tenant boundary. Standalone values constructed directly via ResolvedDomainFrom*
// carry no *Rules reference and should be resolved through *Rules before making security decisions.
type ResolvedDomain struct {
	domain            Domain
	suffix            Suffix
	registrableDomain Domain
	secondLevelDomain Domain
	subDomain         Domain
	origin            *Rules
	originPolicy      SuffixSection
}

// ResolvedDomainFromICANN builds a ResolvedDomain whose suffix comes from the PSL ICANN section
// (PHP: ResolvedDomain::fromICANN).
func ResolvedDomainFromICANN(d Domain, suffixLength int) (ResolvedDomain, error) {
	base := d.WithoutRootLabel()
	suffixDomain, err := base.Slice(0, &suffixLength)
	if err != nil {
		return ResolvedDomain{}, err
	}
	suffixDomain.allowIPv4 = true
	suffix, err := SuffixFromICANNWithDomain(suffixDomain)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return newResolvedDomain(d, suffix)
}

// ResolvedDomainFromPrivate builds a ResolvedDomain whose suffix comes from the PSL PRIVATE section
// (PHP: ResolvedDomain::fromPrivate).
func ResolvedDomainFromPrivate(d Domain, suffixLength int) (ResolvedDomain, error) {
	base := d.WithoutRootLabel()
	suffixDomain, err := base.Slice(0, &suffixLength)
	if err != nil {
		return ResolvedDomain{}, err
	}
	suffixDomain.allowIPv4 = true
	suffix, err := SuffixFromPrivateWithDomain(suffixDomain)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return newResolvedDomain(d, suffix)
}

// ResolvedDomainFromIANA builds a ResolvedDomain whose suffix comes from the IANA TLD list
// (PHP: ResolvedDomain::fromIANA).
func ResolvedDomainFromIANA(d Domain) (ResolvedDomain, error) {
	base := d.WithoutRootLabel()
	one := 1
	suffixDomain, err := base.Slice(0, &one)
	if err != nil {
		return ResolvedDomain{}, err
	}
	suffixDomain.allowIPv4 = true
	suffix, err := SuffixFromIANAWithDomain(suffixDomain)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return newResolvedDomain(d, suffix)
}

// ResolvedDomainFromUnknown builds a ResolvedDomain with an unknown suffix of suffixLength labels
// (0 produces an unresolved domain with null suffix and null registrable domain)
// (PHP: ResolvedDomain::fromUnknown).
func ResolvedDomainFromUnknown(d Domain, suffixLength int) (ResolvedDomain, error) {
	if suffixLength <= 0 {
		suffix := Suffix{domain: Domain{mode: d.mode, allowIPv4: true}, section: SuffixUnknown}
		return newResolvedDomain(d, suffix)
	}
	base := d.WithoutRootLabel()
	suffixDomain, err := base.Slice(0, &suffixLength)
	if err != nil {
		return ResolvedDomain{}, err
	}
	suffixDomain.allowIPv4 = true
	suffix, err := SuffixFromUnknownWithDomain(suffixDomain)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return newResolvedDomain(d, suffix)
}

func newResolvedDomain(domain Domain, suffix Suffix) (ResolvedDomain, error) {
	if suffix.IsNull() {
		nullDomain := domain.Clear()
		return ResolvedDomain{
			domain:            domain,
			suffix:            suffix,
			registrableDomain: nullDomain,
			secondLevelDomain: nullDomain,
			subDomain:         Domain{mode: domain.mode, allowIPv4: true},
		}, nil
	}

	effective := domain.WithoutRootLabel()
	if effective.Count() < 2 {
		return ResolvedDomain{}, resolveUnresolvable(domain)
	}
	if effective.String() == suffix.String() || effective.Count() <= suffix.Count() {
		return ResolvedDomain{}, resolveIdentical(domain)
	}

	suffixLen := suffix.Count()
	regLen := suffixLen + 1
	one := 1

	registrable, err := effective.Slice(0, &regLen)
	if err != nil {
		return ResolvedDomain{}, err
	}

	// Second-level domain and subdomain slices are individual label sequences (not standalone
	// hostnames), so numeric labels like "12345" in "12345.com" or IPv4-shaped subdomains like
	// "1.1.1.1.cloudflare-dns.com" must remain valid, matching PHP's RegisteredName slicing.
	labelBase := effective
	labelBase.allowIPv4 = true
	sld, err := labelBase.Slice(suffixLen, &one)
	if err != nil {
		return ResolvedDomain{}, err
	}
	sub, err := labelBase.Slice(suffixLen+1, nil)
	if err != nil {
		return ResolvedDomain{}, err
	}

	return ResolvedDomain{
		domain:            domain,
		suffix:            suffix,
		registrableDomain: registrable,
		secondLevelDomain: sld,
		subDomain:         sub,
	}, nil
}

// Domain returns the full resolved Domain (PHP: ResolvedDomain::domain).
func (r ResolvedDomain) Domain() Domain { return r.domain }

// RegistrableDomain returns the registrable domain (SLD + public suffix), or a null Domain
// if none could be resolved (PHP: ResolvedDomain::registrableDomain).
func (r ResolvedDomain) RegistrableDomain() Domain { return r.registrableDomain }

// SecondLevelDomain returns the label immediately to the left of the public suffix, or a null
// Domain if none could be resolved (PHP: ResolvedDomain::secondLevelDomain).
func (r ResolvedDomain) SecondLevelDomain() Domain { return r.secondLevelDomain }

// SubDomain returns the labels to the left of the registrable domain, or a null Domain if none
// (PHP: ResolvedDomain::subDomain).
func (r ResolvedDomain) SubDomain() Domain { return r.subDomain }

// Suffix returns the resolved effective top-level domain (PHP: ResolvedDomain::suffix).
func (r ResolvedDomain) Suffix() Suffix { return r.suffix }

// Value returns the full domain string and true if present, or ("", false) when null
// (PHP: ResolvedDomain::value).
func (r ResolvedDomain) Value() (string, bool) { return r.domain.Value() }

// String returns the full domain string or "" when null (PHP: ResolvedDomain::toString).
func (r ResolvedDomain) String() string { return r.domain.String() }

// Count returns the label count of the underlying domain (PHP: count($resolved)).
func (r ResolvedDomain) Count() int { return r.domain.Count() }

// IsNull reports whether the underlying domain is null.
func (r ResolvedDomain) IsNull() bool { return r.domain.IsNull() }

// IsAbsolute reports whether the underlying domain has a trailing root dot
// (PHP: ResolvedDomain::isAbsolute).
func (r ResolvedDomain) IsAbsolute() bool { return r.domain.IsAbsolute() }

func (r ResolvedDomain) withOrigin(rules *Rules, policy SuffixSection) ResolvedDomain {
	r.origin = rules
	r.originPolicy = policy
	return r
}

func (r ResolvedDomain) reresolve(updated Domain) (ResolvedDomain, error) {
	switch r.originPolicy {
	case SuffixICANN:
		return r.origin.GetICANNDomainFor(updated)
	case SuffixPrivate:
		return r.origin.GetPrivateDomainFor(updated)
	default:
		return r.origin.GetCookieDomainFor(updated)
	}
}

// ToASCII converts the resolved domain and its suffix to ASCII (Punycode) form
// (PHP: ResolvedDomain::toAscii).
func (r ResolvedDomain) ToASCII() (ResolvedDomain, error) {
	d, err := r.domain.ToASCII()
	if err != nil {
		return ResolvedDomain{}, err
	}
	s, err := r.suffix.ToASCII()
	if err != nil {
		return ResolvedDomain{}, err
	}
	out, err := newResolvedDomain(d, s)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return out.withOrigin(r.origin, r.originPolicy), nil
}

// ToUnicode converts the resolved domain and its suffix to Unicode form
// (PHP: ResolvedDomain::toUnicode).
func (r ResolvedDomain) ToUnicode() ResolvedDomain {
	d := r.domain.ToUnicode()
	s := r.suffix.ToUnicode()
	res, err := newResolvedDomain(d, s)
	if err != nil {
		return r
	}
	return res.withOrigin(r.origin, r.originPolicy)
}

// WithRootLabel returns an absolute copy ending with "." (PHP: ResolvedDomain::withRootLabel).
func (r ResolvedDomain) WithRootLabel() (ResolvedDomain, error) {
	d, err := r.domain.WithRootLabel()
	if err != nil {
		return ResolvedDomain{}, err
	}
	out, err := newResolvedDomain(d, r.suffix)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return out.withOrigin(r.origin, r.originPolicy), nil
}

// WithoutRootLabel returns a relative copy without a trailing "." (PHP: ResolvedDomain::withoutRootLabel).
func (r ResolvedDomain) WithoutRootLabel() (ResolvedDomain, error) {
	out, err := newResolvedDomain(r.domain.WithoutRootLabel(), r.suffix)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return out.withOrigin(r.origin, r.originPolicy), nil
}

// WithSuffix replaces the resolved domain's suffix with a typed Suffix
// (PHP: ResolvedDomain::withSuffix). If r originated from a *Rules resolver and suffix is non-null,
// the mutated hostname is re-resolved against that *Rules so the resulting suffix classification
// stays consistent with the active Public Suffix List.
func (r ResolvedDomain) WithSuffix(suffix Suffix) (ResolvedDomain, error) {
	base, err := r.domain.WithoutRootLabel().Slice(r.suffix.Count(), nil)
	if err != nil {
		return ResolvedDomain{}, err
	}
	updated, err := base.AppendDomain(suffix.domain)
	if err != nil {
		return ResolvedDomain{}, err
	}
	if r.domain.IsAbsolute() && !updated.IsNull() {
		updated, err = updated.WithRootLabel()
		if err != nil {
			return ResolvedDomain{}, err
		}
	}
	if r.origin != nil && !suffix.IsNull() {
		return r.reresolve(updated)
	}
	normSuffix, err := suffix.Normalize(r.domain)
	if err != nil {
		return ResolvedDomain{}, err
	}
	out, err := newResolvedDomain(updated, normSuffix)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return out.withOrigin(r.origin, r.originPolicy), nil
}

// WithSuffixString replaces the resolved domain's suffix with an unknown suffix parsed from s.
func (r ResolvedDomain) WithSuffixString(s string) (ResolvedDomain, error) {
	suffix, err := SuffixFromUnknown(s)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return r.WithSuffix(suffix)
}

// WithoutSuffix clears the suffix metadata while keeping the remaining labels
// (PHP: ResolvedDomain::withSuffix(null)).
func (r ResolvedDomain) WithoutSuffix() (ResolvedDomain, error) {
	return r.WithSuffix(NullSuffix())
}

// WithSubDomain replaces or adds the subdomain portion (PHP: ResolvedDomain::withSubDomain).
// Pass an empty string only to trigger a SyntaxError, matching PHP; use WithoutSubDomain
// to remove the subdomain.
func (r ResolvedDomain) WithSubDomain(sub string) (ResolvedDomain, error) {
	if r.suffix.IsNull() {
		return ResolvedDomain{}, resolveMissingRegistrable(r.domain)
	}
	subDomain, err := RegisteredNameFromIDNA2008(sub)
	if err != nil {
		return ResolvedDomain{}, err
	}
	if subDomain.IsAbsolute() {
		stripped := subDomain.WithoutRootLabel()
		if stripped.IsNull() {
			return ResolvedDomain{}, syntaxMalformed(subDomain.String())
		}
		subDomain = stripped
	}
	if v1, ok1 := r.subDomain.Value(); ok1 {
		if v2, ok2 := subDomain.Value(); ok2 && v1 == v2 {
			return r, nil
		}
	}
	updated, err := r.registrableDomain.PrependDomain(subDomain)
	if err != nil {
		return ResolvedDomain{}, err
	}
	if r.domain.IsAbsolute() {
		updated, err = updated.WithRootLabel()
		if err != nil {
			return ResolvedDomain{}, err
		}
	}
	if r.origin != nil {
		return r.reresolve(updated)
	}
	return newResolvedDomain(updated, r.suffix)
}

// WithoutSubDomain removes the subdomain portion, leaving only the registrable domain
// (PHP: ResolvedDomain::withSubDomain(null)).
func (r ResolvedDomain) WithoutSubDomain() (ResolvedDomain, error) {
	if r.suffix.IsNull() {
		return ResolvedDomain{}, resolveMissingRegistrable(r.domain)
	}
	if r.subDomain.IsNull() {
		return r, nil
	}
	updated := r.registrableDomain
	if r.domain.IsAbsolute() {
		var err error
		updated, err = updated.WithRootLabel()
		if err != nil {
			return ResolvedDomain{}, err
		}
	}
	if r.origin != nil {
		return r.reresolve(updated)
	}
	return newResolvedDomain(updated, r.suffix)
}

// WithSecondLevelDomain replaces the second-level domain label
// (PHP: ResolvedDomain::withSecondLevelDomain).
func (r ResolvedDomain) WithSecondLevelDomain(label string) (ResolvedDomain, error) {
	if r.suffix.IsNull() {
		return ResolvedDomain{}, resolveMissingRegistrable(r.domain)
	}
	if label == "" {
		return ResolvedDomain{}, resolveInvalidSLD(Domain{value: "", present: true})
	}
	parsed, err := RegisteredNameFromIDNA2008(label)
	if err != nil {
		return ResolvedDomain{}, err
	}
	if parsed.IsAbsolute() {
		if parsed.Count() != 2 {
			return ResolvedDomain{}, resolveInvalidSLD(parsed)
		}
		parsed = parsed.WithoutRootLabel()
	}
	if parsed.Count() != 1 {
		return ResolvedDomain{}, resolveInvalidSLD(parsed)
	}

	withoutSLD, err := r.registrableDomain.WithoutLabel(-1)
	if err != nil {
		return ResolvedDomain{}, err
	}
	newReg, err := withoutSLD.PrependDomain(parsed)
	if err != nil {
		return ResolvedDomain{}, err
	}
	if newReg.String() == r.registrableDomain.String() {
		return r, nil
	}
	updated, err := newReg.PrependDomain(r.subDomain)
	if err != nil {
		return ResolvedDomain{}, err
	}
	if r.domain.IsAbsolute() {
		updated, err = updated.WithRootLabel()
		if err != nil {
			return ResolvedDomain{}, err
		}
	}
	if r.origin != nil {
		return r.reresolve(updated)
	}
	return newResolvedDomain(updated, r.suffix)
}

// When applies onSuccess if condition is true, or onFail if false and non-nil
// (PHP: ResolvedDomain::when).
func (r ResolvedDomain) When(condition bool, onSuccess func(ResolvedDomain) (ResolvedDomain, error), onFail func(ResolvedDomain) (ResolvedDomain, error)) (ResolvedDomain, error) {
	if condition {
		if onSuccess != nil {
			return onSuccess(r)
		}
		return r, nil
	}
	if onFail != nil {
		return onFail(r)
	}
	return r, nil
}

// MarshalJSON encodes the resolved domain as a JSON string or null
// (PHP: ResolvedDomain::jsonSerialize).
func (r ResolvedDomain) MarshalJSON() ([]byte, error) {
	return r.domain.MarshalJSON()
}
