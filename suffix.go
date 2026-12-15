package domainparser

// SuffixSection identifies the origin of a Suffix (ICANN, private, IANA, or unknown).
type SuffixSection uint8

const (
	// SuffixUnknown indicates the suffix was not found in the Public Suffix List or IANA list.
	SuffixUnknown SuffixSection = iota
	// SuffixICANN indicates the suffix comes from the ICANN section of the Public Suffix List.
	SuffixICANN
	// SuffixPrivate indicates the suffix comes from the PRIVATE section of the Public Suffix List.
	SuffixPrivate
	// SuffixIANA indicates the suffix comes from the IANA Root Zone Top-Level Domain list.
	SuffixIANA
)

// String returns the canonical section name ("UNKNOWN", "ICANN", "PRIVATE", or "IANA").
func (s SuffixSection) String() string {
	switch s {
	case SuffixICANN:
		return "ICANN"
	case SuffixPrivate:
		return "PRIVATE"
	case SuffixIANA:
		return "IANA"
	default:
		return "UNKNOWN"
	}
}

func (s SuffixSection) label() string {
	switch s {
	case SuffixICANN:
		return "ICANN"
	case SuffixPrivate:
		return "private"
	case SuffixIANA:
		return "IANA"
	default:
		return "unknown"
	}
}

// Suffix represents an effective top-level domain (eTLD) and its origin section
// (PHP: Pdp\Suffix / Pdp\EffectiveTopLevelDomain).
type Suffix struct {
	domain  Domain
	section SuffixSection
}

// NullSuffix returns an unknown null suffix (PHP: Suffix::fromUnknown(null)).
func NullSuffix() Suffix {
	return Suffix{
		domain:  Domain{mode: IDNA2008, allowIPv4: true},
		section: SuffixUnknown,
	}
}

// SuffixFromICANN constructs a suffix marked as coming from the PSL ICANN section
// (PHP: Suffix::fromICANN).
func SuffixFromICANN(input string) (Suffix, error) {
	d, err := RegisteredNameFromIDNA2008(input)
	if err != nil {
		return Suffix{}, err
	}
	return SuffixFromICANNWithDomain(d)
}

// SuffixFromICANNWithDomain constructs an ICANN suffix from an existing Domain.
func SuffixFromICANNWithDomain(d Domain) (Suffix, error) {
	if d.IsAbsolute() {
		return Suffix{}, syntaxInvalidSuffix(d.displayValue(), "")
	}
	if d.Count() < 1 {
		return Suffix{}, syntaxInvalidSuffix(d.displayValue(), SuffixICANN.String())
	}
	return Suffix{domain: d, section: SuffixICANN}, nil
}

// SuffixFromPrivate constructs a suffix marked as coming from the PSL PRIVATE section
// (PHP: Suffix::fromPrivate).
func SuffixFromPrivate(input string) (Suffix, error) {
	d, err := RegisteredNameFromIDNA2008(input)
	if err != nil {
		return Suffix{}, err
	}
	return SuffixFromPrivateWithDomain(d)
}

// SuffixFromPrivateWithDomain constructs a private suffix from an existing Domain.
func SuffixFromPrivateWithDomain(d Domain) (Suffix, error) {
	if d.IsAbsolute() {
		return Suffix{}, syntaxInvalidSuffix(d.displayValue(), "")
	}
	if d.Count() < 1 {
		return Suffix{}, syntaxInvalidSuffix(d.displayValue(), SuffixPrivate.String())
	}
	return Suffix{domain: d, section: SuffixPrivate}, nil
}

// SuffixFromIANA constructs a suffix marked as coming from the IANA root-zone TLD list
// (PHP: Suffix::fromIANA). IANA suffixes must contain exactly one non-empty label.
func SuffixFromIANA(input string) (Suffix, error) {
	d, err := RegisteredNameFromIDNA2008(input)
	if err != nil {
		return Suffix{}, err
	}
	return SuffixFromIANAWithDomain(d)
}

// SuffixFromIANAWithDomain constructs an IANA suffix from an existing Domain.
func SuffixFromIANAWithDomain(d Domain) (Suffix, error) {
	if d.IsAbsolute() {
		return Suffix{}, syntaxInvalidSuffix(d.displayValue(), "")
	}
	if d.Count() != 1 {
		return Suffix{}, syntaxInvalidSuffix(d.displayValue(), SuffixIANA.String())
	}
	return Suffix{domain: d, section: SuffixIANA}, nil
}

// SuffixFromUnknown constructs a suffix marked as unknown (PHP: Suffix::fromUnknown).
func SuffixFromUnknown(input string) (Suffix, error) {
	d, err := RegisteredNameFromIDNA2008(input)
	if err != nil {
		return Suffix{}, err
	}
	return SuffixFromUnknownWithDomain(d)
}

// SuffixFromUnknownWithDomain constructs an unknown suffix from an existing Domain.
func SuffixFromUnknownWithDomain(d Domain) (Suffix, error) {
	if d.IsAbsolute() {
		return Suffix{}, syntaxInvalidSuffix(d.displayValue(), "")
	}
	return Suffix{domain: d, section: SuffixUnknown}, nil
}

// Domain returns the underlying Domain value object (PHP: Suffix::domain).
func (s Suffix) Domain() Domain { return s.domain }

// Section returns the suffix's origin section.
func (s Suffix) Section() SuffixSection { return s.section }

// IsKnown reports whether the suffix matched a known PSL or IANA entry (PHP: Suffix::isKnown).
func (s Suffix) IsKnown() bool { return s.section != SuffixUnknown }

// IsIANA reports whether the suffix comes from the IANA TLD list (PHP: Suffix::isIANA).
func (s Suffix) IsIANA() bool { return s.section == SuffixIANA }

// IsPublicSuffix reports whether the suffix comes from the PSL ICANN or PRIVATE section
// (PHP: Suffix::isPublicSuffix).
func (s Suffix) IsPublicSuffix() bool {
	return s.section == SuffixICANN || s.section == SuffixPrivate
}

// IsICANN reports whether the suffix comes from the PSL ICANN section (PHP: Suffix::isICANN).
func (s Suffix) IsICANN() bool { return s.section == SuffixICANN }

// IsPrivate reports whether the suffix comes from the PSL PRIVATE section (PHP: Suffix::isPrivate).
func (s Suffix) IsPrivate() bool { return s.section == SuffixPrivate }

// IsNull reports whether the suffix has no value.
func (s Suffix) IsNull() bool { return s.domain.IsNull() }

// IsAbsolute reports whether the suffix ends with a root label (PHP: Suffix::isAbsolute).
func (s Suffix) IsAbsolute() bool { return s.domain.IsAbsolute() }

// Value returns the suffix string and true if present, or ("", false) when null (PHP: Suffix::value).
func (s Suffix) Value() (string, bool) { return s.domain.Value() }

// String returns the suffix string or "" when null (PHP: Suffix::toString).
func (s Suffix) String() string { return s.domain.String() }

// Count returns the number of labels in the suffix (PHP: count($suffix)).
func (s Suffix) Count() int { return s.domain.Count() }

// ToASCII returns the suffix converted to ASCII (Punycode) form (PHP: Suffix::toAscii).
func (s Suffix) ToASCII() (Suffix, error) {
	d, err := s.domain.ToASCII()
	if err != nil {
		return Suffix{}, err
	}
	return Suffix{domain: d, section: s.section}, nil
}

// ToUnicode returns the suffix converted to Unicode form (PHP: Suffix::toUnicode).
func (s Suffix) ToUnicode() Suffix {
	return Suffix{domain: s.domain.ToUnicode(), section: s.section}
}

// WithRootLabel appends the root label to the suffix (PHP: Suffix::withRootLabel).
func (s Suffix) WithRootLabel() (Suffix, error) {
	d, err := s.domain.WithRootLabel()
	if err != nil {
		return Suffix{}, err
	}
	return Suffix{domain: d, section: s.section}, nil
}

// WithoutRootLabel strips the root label from the suffix (PHP: Suffix::withoutRootLabel).
func (s Suffix) WithoutRootLabel() Suffix {
	return Suffix{domain: s.domain.WithoutRootLabel(), section: s.section}
}

// Normalize formats the suffix to match the ASCII/Unicode representation and IDNA mode
// of the given domain (PHP: Suffix::normalize).
func (s Suffix) Normalize(domain Domain) (Suffix, error) {
	if s.domain.IsNull() {
		return Suffix{domain: domain.Clear(), section: s.section}, nil
	}
	base := Domain{mode: domain.mode, allowIPv4: true}
	u := s.ToUnicode()
	nd, err := base.AppendDomain(u.domain)
	if err != nil {
		return Suffix{}, err
	}
	if domain.IsASCII() {
		nd, err = nd.ToASCII()
		if err != nil {
			return Suffix{}, err
		}
	}
	return Suffix{domain: nd, section: s.section}, nil
}

// When applies onSuccess if condition is true, or onFail if false and non-nil
// (PHP: Suffix::when).
func (s Suffix) When(condition bool, onSuccess func(Suffix) (Suffix, error), onFail func(Suffix) (Suffix, error)) (Suffix, error) {
	if condition {
		if onSuccess != nil {
			return onSuccess(s)
		}
		return s, nil
	}
	if onFail != nil {
		return onFail(s)
	}
	return s, nil
}

// MarshalJSON encodes the suffix as a JSON string or null (PHP: Suffix::jsonSerialize).
func (s Suffix) MarshalJSON() ([]byte, error) {
	return s.domain.MarshalJSON()
}
