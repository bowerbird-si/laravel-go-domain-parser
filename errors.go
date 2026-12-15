package domainparser

import (
	"errors"
	"fmt"
)

// Root and category sentinel errors matching jeremykendall/php-domain-parser exceptions.
var (
	// ErrCannotProcessHost is the root sentinel for all domain parsing, resolution, and loading errors
	// (PHP: Pdp\CannotProcessHost).
	ErrCannotProcessHost = errors.New("domainparser: cannot process host")

	// ErrSyntax reports an invalid host, domain, suffix, or label index (PHP: Pdp\SyntaxError).
	ErrSyntax = errors.New("domainparser: syntax error")
	// ErrInvalidCharacters reports URI delimiters, spaces, or disallowed characters in a host.
	ErrInvalidCharacters = errors.New("domainparser: host contains invalid characters")
	// ErrMalformedHost reports a malformed host value, invalid length, or invalid UTF-8/percent encoding.
	ErrMalformedHost = errors.New("domainparser: host is malformed")
	// ErrIDNA reports a UTS #46 / IDNA conversion or validation error.
	ErrIDNA = errors.New("domainparser: invalid host for IDNA conversion")
	// ErrInvalidSuffix reports an invalid suffix value for its section.
	ErrInvalidSuffix = errors.New("domainparser: invalid suffix")
	// ErrUnsupportedType reports an IPv4 or IP literal passed where a domain name is required.
	ErrUnsupportedType = errors.New("domainparser: unsupported host type")
	// ErrInvalidLabelKey reports an out-of-range label index.
	ErrInvalidLabelKey = errors.New("domainparser: invalid label key")

	// ErrUnableToResolve reports a domain that cannot be resolved against a suffix list
	// (PHP: Pdp\UnableToResolveDomain).
	ErrUnableToResolve = errors.New("domainparser: unable to resolve domain")
	// ErrUnresolvableDomain reports a domain that cannot contain a public suffix (e.g. single-label host).
	ErrUnresolvableDomain = errors.New("domainparser: domain cannot contain a public suffix")
	// ErrIdenticalSuffix reports that the domain and its matched suffix are identical.
	ErrIdenticalSuffix = errors.New("domainparser: domain and public suffix are identical")
	// ErrMissingSuffix reports that no suffix was found in the requested section (ICANN, private, or IANA).
	ErrMissingSuffix = errors.New("domainparser: domain does not contain a matching suffix")
	// ErrMissingRegistrableDomain reports an operation that requires a registrable domain.
	ErrMissingRegistrableDomain = errors.New("domainparser: domain has no registrable domain")
	// ErrInvalidSecondLevelDomain reports a second-level domain replacement that is not a single label.
	ErrInvalidSecondLevelDomain = errors.New("domainparser: invalid second-level domain")

	// ErrUnableToLoadResource reports a failure reading or fetching a PSL or IANA resource
	// (PHP: Pdp\UnableToLoadResource).
	ErrUnableToLoadResource = errors.New("domainparser: unable to load resource")
	// ErrInvalidURI reports a missing file or disallowed/invalid resource URI.
	ErrInvalidURI = errors.New("domainparser: invalid resource URI or path")
	// ErrUnavailableService reports a network or transport error while fetching a resource.
	ErrUnavailableService = errors.New("domainparser: could not access remote resource")
	// ErrUnexpectedStatusCode reports an unexpected HTTP status code while fetching a resource.
	ErrUnexpectedStatusCode = errors.New("domainparser: unexpected HTTP status code")
	// ErrListTooLarge reports a PSL or IANA list that exceeds the configured maximum byte limit.
	ErrListTooLarge = errors.New("domainparser: resource exceeds maximum allowed size")

	// ErrUnableToLoadPublicSuffixList reports invalid content while parsing a Public Suffix List
	// (PHP: Pdp\UnableToLoadPublicSuffixList).
	ErrUnableToLoadPublicSuffixList = errors.New("domainparser: unable to load public suffix list")

	// ErrUnableToLoadTopLevelDomainList reports invalid content while parsing an IANA TLD list
	// (PHP: Pdp\UnableToLoadTopLevelDomainList).
	ErrUnableToLoadTopLevelDomainList = errors.New("domainparser: unable to load top-level domain list")
)

// SyntaxError represents a syntax or IDNA validation failure (PHP: Pdp\SyntaxError).
type SyntaxError struct {
	Host     string
	Message  string
	Cause    error
	IDNAInfo *IDNAInfo
}

// Error implements error.
func (e *SyntaxError) Error() string {
	return e.Message
}

// Unwrap exposes the sentinel chain: ErrCannotProcessHost, ErrSyntax, and Cause.
func (e *SyntaxError) Unwrap() []error {
	errs := []error{ErrCannotProcessHost, ErrSyntax}
	if e.Cause != nil {
		errs = append(errs, e.Cause)
	}
	return errs
}

const maxErrorHostBytes = 128

func boundErrorHost(host string) string {
	if len(host) <= maxErrorHostBytes {
		return host
	}
	return host[:maxErrorHostBytes] + "...(truncated)"
}

func syntaxInvalidCharacters(host string) error {
	h := boundErrorHost(host)
	return &SyntaxError{
		Host:    h,
		Message: fmt.Sprintf("the host %q is invalid: it contains invalid characters", h),
		Cause:   ErrInvalidCharacters,
	}
}

func syntaxMalformed(host string) error {
	h := boundErrorHost(host)
	return &SyntaxError{
		Host:    h,
		Message: fmt.Sprintf("the host %q is malformed; verify its length and characters", h),
		Cause:   ErrMalformedHost,
	}
}

func syntaxIDNA(host string, info *IDNAInfo, cause error) error {
	h := boundErrorHost(host)
	msg := fmt.Sprintf("the host %q is invalid for IDNA conversion", h)
	if cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, cause)
	}
	return &SyntaxError{
		Host:     h,
		Message:  msg,
		Cause:    ErrIDNA,
		IDNAInfo: info,
	}
}

func syntaxInvalidSuffix(suffix string, section string) error {
	s := boundErrorHost(suffix)
	msg := fmt.Sprintf("the suffix %q is invalid", s)
	if section != "" {
		msg = fmt.Sprintf("the suffix %q is an invalid %s suffix", s, section)
	}
	return &SyntaxError{
		Host:    s,
		Message: msg,
		Cause:   ErrInvalidSuffix,
	}
}

func syntaxUnsupportedType(host string) error {
	h := boundErrorHost(host)
	return &SyntaxError{
		Host:    h,
		Message: fmt.Sprintf("the domain %q is invalid: IP addresses are not domain names", h),
		Cause:   ErrUnsupportedType,
	}
}

func syntaxInvalidLabelKey(host string, key int) error {
	h := boundErrorHost(host)
	return &SyntaxError{
		Host:    h,
		Message: fmt.Sprintf("the label key %d is invalid for domain %q", key, h),
		Cause:   ErrInvalidLabelKey,
	}
}

// ResolveError represents a domain resolution failure (PHP: Pdp\UnableToResolveDomain).
type ResolveError struct {
	Domain  Domain
	Section SuffixSection
	Message string
	Cause   error
}

// Error implements error.
func (e *ResolveError) Error() string {
	return e.Message
}

// Unwrap exposes the sentinel chain: ErrCannotProcessHost, ErrUnableToResolve, and Cause.
func (e *ResolveError) Unwrap() []error {
	errs := []error{ErrCannotProcessHost, ErrUnableToResolve}
	if e.Cause != nil {
		errs = append(errs, e.Cause)
	}
	return errs
}

func resolveUnresolvable(d Domain) error {
	return &ResolveError{
		Domain:  d,
		Message: fmt.Sprintf("the domain %q cannot contain a public suffix", d.displayValue()),
		Cause:   ErrUnresolvableDomain,
	}
}

func resolveIdentical(d Domain) error {
	return &ResolveError{
		Domain:  d,
		Message: fmt.Sprintf("the public suffix and the domain name are identical: %q", d.String()),
		Cause:   ErrIdenticalSuffix,
	}
}

func resolveMissingSuffix(d Domain, section SuffixSection) error {
	return &ResolveError{
		Domain:  d,
		Section: section,
		Message: fmt.Sprintf("the domain %q does not contain a %q TLD", d.displayValue(), section.label()),
		Cause:   ErrMissingSuffix,
	}
}

func resolveMissingRegistrable(d Domain) error {
	return &ResolveError{
		Domain:  d,
		Message: fmt.Sprintf("domain %q has no registrable domain part", d.displayValue()),
		Cause:   ErrMissingRegistrableDomain,
	}
}

func resolveInvalidSLD(d Domain) error {
	return &ResolveError{
		Domain:  d,
		Message: fmt.Sprintf("the submitted second-level domain %q is invalid; it must contain exactly one label", d.displayValue()),
		Cause:   ErrInvalidSecondLevelDomain,
	}
}

// LoadError represents a resource loading or parsing failure
// (PHP: Pdp\UnableToLoadResource, Pdp\UnableToLoadPublicSuffixList, Pdp\UnableToLoadTopLevelDomainList).
type LoadError struct {
	Category   error
	Cause      error
	Source     string
	StatusCode int
	Message    string
	Err        error
}

// Error implements error.
func (e *LoadError) Error() string {
	return e.Message
}

// Unwrap exposes ErrCannotProcessHost, Category, Cause, and underlying Err.
func (e *LoadError) Unwrap() []error {
	errs := []error{ErrCannotProcessHost}
	if e.Category != nil {
		errs = append(errs, e.Category)
	}
	if e.Cause != nil {
		errs = append(errs, e.Cause)
	}
	if e.Err != nil {
		errs = append(errs, e.Err)
	}
	return errs
}
