package domainparser

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

// Domain is an immutable, validated domain name value object
// (PHP: Pdp\Domain and Pdp\RegisteredName).
//
// The zero value of Domain represents PHP's null domain (IsNull() == true, Count() == 0).
// Labels are indexed from right to left (0 is the TLD or the empty root label for an
// absolute domain; -1 is the leftmost label), matching PHP's Pdp\Domain.
type Domain struct {
	value     string
	present   bool
	mode      IDNAMode
	allowIPv4 bool
}

// NullDomain returns a null IDNA2008 Domain (PHP: Domain::fromIDNA2008(null)).
func NullDomain() Domain {
	return Domain{mode: IDNA2008}
}

// NullDomainIDNA2003 returns a null IDNA2003 Domain (PHP: Domain::fromIDNA2003(null)).
func NullDomainIDNA2003() Domain {
	return Domain{mode: IDNA2003}
}

// ParseDomain parses and validates a domain name using IDNA2008 rules
// (PHP: Domain::fromIDNA2008). IPv4 literals are rejected with ErrUnsupportedType.
func ParseDomain(input string) (Domain, error) {
	return DomainFromIDNA2008(input)
}

// DomainFromIDNA2008 parses and validates a domain name using IDNA2008 rules
// (PHP: Domain::fromIDNA2008). IPv4 literals are rejected with ErrUnsupportedType.
func DomainFromIDNA2008(input string) (Domain, error) {
	return parseDomain(input, IDNA2008, false)
}

// DomainFromIDNA2003 parses and validates a domain name using legacy IDNA2003 rules
// (PHP: Domain::fromIDNA2003). IPv4 literals are rejected with ErrUnsupportedType.
func DomainFromIDNA2003(input string) (Domain, error) {
	return parseDomain(input, IDNA2003, false)
}

// RegisteredNameFromIDNA2008 parses a registered name using IDNA2008 rules, permitting
// IPv4 literals (PHP: RegisteredName::fromIDNA2008).
func RegisteredNameFromIDNA2008(input string) (Domain, error) {
	return parseDomain(input, IDNA2008, true)
}

// RegisteredNameFromIDNA2003 parses a registered name using IDNA2003 rules, permitting
// IPv4 literals (PHP: RegisteredName::fromIDNA2003).
func RegisteredNameFromIDNA2003(input string) (Domain, error) {
	return parseDomain(input, IDNA2003, true)
}

func parseDomain(input string, mode IDNAMode, allowIPv4 bool) (Domain, error) {
	if len(input) > MaxRawInputBytes {
		return Domain{}, syntaxMalformed(input)
	}
	if !utf8.ValidString(input) {
		return Domain{}, syntaxMalformed(input)
	}
	if input == "" {
		return Domain{value: "", present: true, mode: mode, allowIPv4: allowIPv4}, nil
	}
	if isWHATWGIPv4(input) {
		if !allowIPv4 {
			return Domain{}, syntaxUnsupportedType(input)
		}
		if isIPv4(input) {
			return Domain{value: input, present: true, mode: mode, allowIPv4: true}, nil
		}
	}

	decoded, ok := decodeNonASCIIPercent(input)
	if !ok || !utf8.ValidString(decoded) {
		return Domain{}, syntaxMalformed(input)
	}
	if isWHATWGIPv4(decoded) {
		if !allowIPv4 {
			return Domain{}, syntaxUnsupportedType(decoded)
		}
		if isIPv4(decoded) {
			return Domain{value: decoded, present: true, mode: mode, allowIPv4: true}, nil
		}
	}

	if hasURIDelimiter(decoded) {
		return Domain{}, syntaxInvalidCharacters(input)
	}

	if !hasNonASCIIOrControl(decoded) {
		if strings.ContainsRune(decoded, 0x7f) || !isValidASCIIHost(decoded) {
			return Domain{}, syntaxMalformed(input)
		}
		lower := strings.ToLower(decoded)
		if !allowIPv4 && isWHATWGIPv4(lower) {
			return Domain{}, syntaxUnsupportedType(lower)
		}
		if strings.Contains(lower, "xn--") {
			if _, err := idnaToASCII(lower, mode); err != nil {
				return Domain{}, err
			}
		}
		return Domain{
			value:     lower,
			present:   true,
			mode:      mode,
			allowIPv4: allowIPv4,
		}, nil
	}

	asciiInfo, err := idnaToASCII(decoded, mode)
	if err != nil {
		return Domain{}, err
	}
	if !allowIPv4 && isWHATWGIPv4(asciiInfo.Result()) {
		return Domain{}, syntaxUnsupportedType(asciiInfo.Result())
	}
	uniInfo := idnaToUnicode(asciiInfo.Result(), mode)
	return Domain{
		value:     uniInfo.Result(),
		present:   true,
		mode:      mode,
		allowIPv4: allowIPv4,
	}, nil
}

// IsNull reports whether the domain is PHP's null domain (no value).
func (d Domain) IsNull() bool { return !d.present }

// Value returns the domain string and true if present, or ("", false) for a null domain
// (PHP: Domain::value).
func (d Domain) Value() (string, bool) {
	if !d.present {
		return "", false
	}
	return d.value, true
}

// String returns the domain string, or "" for a null domain (PHP: Domain::toString).
func (d Domain) String() string {
	if !d.present {
		return ""
	}
	return d.value
}

func (d Domain) displayValue() string {
	if !d.present {
		return "NULL"
	}
	return d.value
}

// Mode returns the IDNAMode (IDNA2008 or IDNA2003) used by this domain.
func (d Domain) Mode() IDNAMode { return d.mode }

// IsASCII reports whether the domain contains only ASCII characters (or is null)
// (PHP: Domain::isAscii).
func (d Domain) IsASCII() bool {
	if !d.present {
		return true
	}
	return !hasNonASCIIOrControl(d.value)
}

// IsAbsolute reports whether the domain ends with the root label "." (or is the empty string "")
// (PHP: Domain::isAbsolute).
func (d Domain) IsAbsolute() bool {
	lbl, ok := d.Label(0)
	return ok && lbl == ""
}

// Labels returns the domain's labels from right to left (TLD first), matching PHP's Domain::labels.
func (d Domain) Labels() []string {
	if !d.present {
		return nil
	}
	parts := strings.Split(d.value, ".")
	slices.Reverse(parts)
	return parts
}

// Count returns the number of labels in the domain (0 for null, 1 for "")
// (PHP: count($domain)).
func (d Domain) Count() int {
	if !d.present {
		return 0
	}
	return strings.Count(d.value, ".") + 1
}

// Label returns the label at key (0 is rightmost/TLD; negative indices count from the left,
// so -1 is the leftmost label), matching PHP's Domain::label.
func (d Domain) Label(key int) (string, bool) {
	labels := d.Labels()
	n := len(labels)
	if key < 0 {
		key += n
	}
	if key < 0 || key >= n {
		return "", false
	}
	return labels[key], true
}

// Keys returns all label offsets matching label, or all offsets [0..n-1] when filter is nil
// (PHP: Domain::keys).
func (d Domain) Keys(filter *string) []int {
	labels := d.Labels()
	if len(labels) == 0 {
		return []int{}
	}
	if filter == nil {
		out := make([]int, len(labels))
		for i := range labels {
			out[i] = i
		}
		return out
	}
	out := make([]int, 0)
	for i, lbl := range labels {
		if lbl == *filter {
			out = append(out, i)
		}
	}
	return out
}

// ToASCII returns the domain converted to IDNA ASCII (Punycode) form (PHP: Domain::toAscii).
func (d Domain) ToASCII() (Domain, error) {
	if !d.present || d.value == "" {
		return d, nil
	}
	info, err := idnaToASCII(d.value, d.mode)
	if err != nil {
		return Domain{}, err
	}
	if info.Result() == d.value {
		return d, nil
	}
	return parseDomain(info.Result(), d.mode, d.allowIPv4)
}

// ToUnicode returns the domain converted to Unicode form (PHP: Domain::toUnicode).
// Like PHP, ToUnicode never fails; invalid ACE labels remain in ASCII form.
func (d Domain) ToUnicode() Domain {
	if !d.present || d.value == "" {
		return d
	}
	info := idnaToUnicode(d.value, d.mode)
	if info.Result() == d.value {
		return d
	}
	return Domain{
		value:     info.Result(),
		present:   true,
		mode:      d.mode,
		allowIPv4: d.allowIPv4,
	}
}

// Clear returns a null domain preserving the IDNA mode (PHP: Domain::clear).
func (d Domain) Clear() Domain {
	return Domain{mode: d.mode, allowIPv4: d.allowIPv4}
}

// WithRootLabel appends the root label "." if the domain is not already absolute
// (PHP: Domain::withRootLabel).
func (d Domain) WithRootLabel() (Domain, error) {
	if d.IsAbsolute() {
		return d, nil
	}
	return d.Append("")
}

// WithoutRootLabel removes the trailing root label "." if present (PHP: Domain::withoutRootLabel).
func (d Domain) WithoutRootLabel() Domain {
	if !d.IsAbsolute() {
		return d
	}
	sliced, err := d.Slice(1, nil)
	if err != nil {
		return d.Clear()
	}
	return sliced
}

// Prepend adds one or more labels to the left side of the domain (PHP: Domain::prepend).
func (d Domain) Prepend(label string) (Domain, error) {
	return d.WithLabel(d.Count(), label)
}

// PrependDomain prepends another Domain to the left side of the domain.
// If other is null, d is returned unchanged.
func (d Domain) PrependDomain(other Domain) (Domain, error) {
	if other.IsNull() {
		return d, nil
	}
	return d.WithLabel(d.Count(), other.value)
}

// Append adds one or more labels to the right side of the domain (PHP: Domain::append).
func (d Domain) Append(label string) (Domain, error) {
	return d.WithLabel(-d.Count()-1, label)
}

// AppendDomain appends another Domain to the right side of the domain.
// If other is null, d is returned unchanged.
func (d Domain) AppendDomain(other Domain) (Domain, error) {
	if other.IsNull() {
		return d, nil
	}
	return d.WithLabel(-d.Count()-1, other.value)
}

// WithLabel replaces or inserts a label at offset key (right-to-left indexing; negative offsets
// count from the left), matching PHP's Domain::withLabel.
func (d Domain) WithLabel(key int, label string) (Domain, error) {
	labels := d.Labels()
	n := len(labels)
	if key < -n-1 || key > n {
		return Domain{}, syntaxInvalidLabelKey(d.displayValue(), key)
	}
	if key < 0 {
		key = n + key
	}

	normalized, err := d.normalizeInsertedLabel(label)
	if err != nil {
		return Domain{}, err
	}

	// Inserting at -1 (which maps to key == -1 after n + (-n-1) == -1) appends to the right.
	if key == -1 {
		next := make([]string, 0, n+1)
		next = append(next, normalized)
		next = append(next, labels...)
		return d.rebuildFromReversedLabels(next)
	}
	if key == n {
		next := make([]string, 0, n+1)
		next = append(next, labels...)
		next = append(next, normalized)
		return d.rebuildFromReversedLabels(next)
	}
	if labels[key] == normalized {
		return d, nil
	}
	next := slices.Clone(labels)
	next[key] = normalized
	return d.rebuildFromReversedLabels(next)
}

func (d Domain) normalizeInsertedLabel(label string) (string, error) {
	if !d.present {
		return label, nil
	}
	if label == "" {
		return "", nil
	}
	if d.IsASCII() {
		info, err := idnaToASCII(label, d.mode)
		if err != nil {
			return "", err
		}
		return info.Result(), nil
	}
	return idnaToUnicode(label, d.mode).Result(), nil
}

// WithoutLabel removes the labels at the given offsets (PHP: Domain::withoutLabel).
func (d Domain) WithoutLabel(keys ...int) (Domain, error) {
	if len(keys) == 0 {
		return d, nil
	}
	labels := d.Labels()
	n := len(labels)
	toDelete := make(map[int]struct{}, len(keys))
	for _, offset := range keys {
		if offset < -n || offset > n-1 {
			return Domain{}, syntaxInvalidLabelKey(d.displayValue(), offset)
		}
		if offset < 0 {
			offset += n
		}
		toDelete[offset] = struct{}{}
	}

	kept := make([]string, 0, n)
	for i, lbl := range labels {
		if _, drop := toDelete[i]; !drop {
			kept = append(kept, lbl)
		}
	}
	if len(kept) == 0 {
		return d.Clear(), nil
	}
	return d.rebuildFromReversedLabels(kept)
}

// Slice extracts a contiguous range of labels from offset with optional length
// (PHP: Domain::slice). Pass nil for length to slice through the end.
func (d Domain) Slice(offset int, length *int) (Domain, error) {
	labels := d.Labels()
	n := len(labels)
	if offset < -n || offset > n {
		return Domain{}, syntaxInvalidLabelKey(d.displayValue(), offset)
	}
	start := offset
	if start < 0 {
		start = n + start
	}
	end := n
	if length != nil {
		if *length >= 0 {
			end = min(start+*length, n)
		} else {
			end = max(n+*length, start)
		}
	}
	if start >= end {
		return d.Clear(), nil
	}
	sub := labels[start:end]
	if len(sub) == n {
		return d, nil
	}
	return d.rebuildFromReversedLabels(sub)
}

func (d Domain) rebuildFromReversedLabels(reversed []string) (Domain, error) {
	if len(reversed) == 0 {
		return d.Clear(), nil
	}
	ordered := slices.Clone(reversed)
	slices.Reverse(ordered)
	joined := strings.Join(ordered, ".")
	return parseDomain(joined, d.mode, d.allowIPv4)
}

// When applies onSuccess if condition is true, or onFail if false and non-nil
// (PHP: Domain::when).
func (d Domain) When(condition bool, onSuccess func(Domain) (Domain, error), onFail func(Domain) (Domain, error)) (Domain, error) {
	if condition {
		if onSuccess != nil {
			return onSuccess(d)
		}
		return d, nil
	}
	if onFail != nil {
		return onFail(d)
	}
	return d, nil
}

// MarshalJSON encodes the domain as a JSON string, or null for a null domain
// (PHP: Domain::jsonSerialize).
func (d Domain) MarshalJSON() ([]byte, error) {
	if !d.present {
		return []byte("null"), nil
	}
	return json.Marshal(d.value)
}
