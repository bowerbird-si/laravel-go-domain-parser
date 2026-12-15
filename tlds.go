package domainparser

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

var ianaHeaderRegexp = regexp.MustCompile(`^# Version (\d+), Last Updated (.+)$`)

// TopLevelDomains is an immutable, concurrency-safe IANA Root Zone Top-Level Domain list
// resolver (PHP: Pdp\TopLevelDomains / Pdp\TopLevelDomainList).
type TopLevelDomains struct {
	records     map[string]struct{}
	order       []string
	version     string
	lastUpdated time.Time
}

// ParseTopLevelDomains parses an IANA Root Zone TLD list from a string
// (PHP: TopLevelDomains::fromString).
func ParseTopLevelDomains(content string) (*TopLevelDomains, error) {
	return TopLevelDomainsFromString(content)
}

// TopLevelDomainsFromString parses an IANA Root Zone TLD list from a string
// (PHP: TopLevelDomains::fromString), enforcing DefaultMaxListBytes (or WithMaxListBytes).
func TopLevelDomainsFromString(content string, opts ...LoadOption) (*TopLevelDomains, error) {
	cfg := resolveLoadConfig(opts)
	if int64(len(content)) > cfg.maxBytes {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrListTooLarge,
			Source:   "string",
			Message:  fmt.Sprintf("top-level domain list exceeds maximum size of %d bytes", cfg.maxBytes),
		}
	}
	return parseTopLevelDomainsBytes([]byte(content))
}

// TopLevelDomainsFromReader reads and parses an IANA Root Zone TLD list from r,
// enforcing DefaultMaxListBytes (or WithMaxListBytes).
func TopLevelDomainsFromReader(r io.Reader, opts ...LoadOption) (*TopLevelDomains, error) {
	cfg := resolveLoadConfig(opts)
	raw, err := readBounded(r, cfg.maxBytes, "reader")
	if err != nil {
		return nil, err
	}
	return parseTopLevelDomainsBytes(raw)
}

// TopLevelDomainsFromFile reads and parses an IANA Root Zone TLD list from a local file path
// (PHP: TopLevelDomains::fromPath), enforcing DefaultMaxListBytes (or WithMaxListBytes).
func TopLevelDomainsFromFile(path string, opts ...LoadOption) (*TopLevelDomains, error) {
	cfg := resolveLoadConfig(opts)
	raw, err := readLocalFileBounded(path, cfg.maxBytes)
	if err != nil {
		return nil, err
	}
	return parseTopLevelDomainsBytes(raw)
}

func parseTopLevelDomainsBytes(content []byte) (*TopLevelDomains, error) {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 4096), 64*1024)

	var (
		hasHeader   bool
		version     string
		lastUpdated time.Time
		records     = make(map[string]struct{})
		order       = make([]string, 0, 128)
		parsedLines int
	)

	for scanner.Scan() {
		rawLine := strings.TrimSuffix(scanner.Text(), "\r")
		if rawLine == "" {
			continue
		}
		line := strings.TrimSpace(rawLine)
		if !hasHeader {
			ver, updated, err := parseIANAHeader(line)
			if err != nil {
				return nil, err
			}
			version = ver
			lastUpdated = updated
			hasHeader = true
			continue
		}

		if strings.Contains(line, "#") {
			return nil, &LoadError{
				Category: ErrUnableToLoadTopLevelDomainList,
				Source:   line,
				Message:  fmt.Sprintf("invalid line content: %s", line),
			}
		}

		parsedLines++
		if parsedLines > MaxTLDCount {
			return nil, &LoadError{
				Category: ErrUnableToLoadTopLevelDomainList,
				Cause:    ErrListTooLarge,
				Message:  fmt.Sprintf("top-level domain list exceeds maximum of %d entries", MaxTLDCount),
			}
		}

		suffix, err := SuffixFromIANA(line)
		if err != nil {
			return nil, &LoadError{
				Category: ErrUnableToLoadTopLevelDomainList,
				Source:   line,
				Message:  fmt.Sprintf("invalid top-level domain: %s", line),
				Err:      err,
			}
		}
		asciiSuffix, err := suffix.ToASCII()
		if err != nil {
			return nil, &LoadError{
				Category: ErrUnableToLoadTopLevelDomainList,
				Source:   line,
				Message:  fmt.Sprintf("invalid top-level domain: %s", line),
				Err:      err,
			}
		}
		key := asciiSuffix.String()
		if _, exists := records[key]; !exists {
			records[key] = struct{}{}
			order = append(order, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, &LoadError{
			Category: ErrUnableToLoadTopLevelDomainList,
			Message:  fmt.Sprintf("failed to scan top-level domain list: %v", err),
			Err:      err,
		}
	}
	if !hasHeader || len(records) == 0 {
		return nil, &LoadError{
			Category: ErrUnableToLoadTopLevelDomainList,
			Message:  "invalid content: top-level domain list conversion failed",
		}
	}

	return &TopLevelDomains{
		records:     records,
		order:       order,
		version:     version,
		lastUpdated: lastUpdated,
	}, nil
}

func parseIANAHeader(line string) (string, time.Time, error) {
	matches := ianaHeaderRegexp.FindStringSubmatch(line)
	if len(matches) != 3 {
		return "", time.Time{}, &LoadError{
			Category: ErrUnableToLoadTopLevelDomainList,
			Source:   line,
			Message:  fmt.Sprintf("invalid version line: %s", line),
		}
	}
	// IANA date format: "Tue Dec 15 07:07:01 2026 UTC" (or single-digit day).
	parsed, err := time.Parse("Mon Jan 2 15:04:05 2006 MST", matches[2])
	if err != nil {
		return "", time.Time{}, &LoadError{
			Category: ErrUnableToLoadTopLevelDomainList,
			Source:   line,
			Message:  fmt.Sprintf("invalid version line date: %s", line),
			Err:      err,
		}
	}
	return matches[1], parsed.UTC(), nil
}

// Version returns the IANA serial version string (e.g. "2026121500") (PHP: TopLevelDomains::version).
func (t *TopLevelDomains) Version() string {
	if t == nil {
		return ""
	}
	return t.version
}

// LastUpdated returns the UTC timestamp from the IANA header (PHP: TopLevelDomains::lastUpdated).
func (t *TopLevelDomains) LastUpdated() time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.lastUpdated
}

// Count returns the number of TLDs in the list (PHP: count($tlds)).
func (t *TopLevelDomains) Count() int {
	if t == nil {
		return 0
	}
	return len(t.records)
}

// IsEmpty reports whether the list has no TLD entries (PHP: TopLevelDomains::isEmpty).
func (t *TopLevelDomains) IsEmpty() bool {
	return t.Count() == 0
}

// All returns all TLD entries in list order (PHP: TopLevelDomains::getIterator).
func (t *TopLevelDomains) All() []string {
	if t == nil || len(t.order) == 0 {
		return nil
	}
	out := make([]string, len(t.order))
	copy(out, t.order)
	return out
}

// Contains reports whether tld (ASCII, uppercase, or Unicode) is present in the IANA list.
func (t *TopLevelDomains) Contains(tld string) bool {
	if t == nil || tld == "" {
		return false
	}
	suffix, err := SuffixFromIANA(tld)
	if err != nil {
		return false
	}
	ascii, err := suffix.ToASCII()
	if err != nil {
		return false
	}
	_, ok := t.records[ascii.String()]
	return ok
}

func (t *TopLevelDomains) containsDomainTLD(d Domain) bool {
	if t == nil {
		return false
	}
	base := d.WithoutRootLabel()
	if base.IsNull() {
		return false
	}
	ascii, err := base.ToASCII()
	if err != nil {
		return false
	}
	tld, ok := ascii.Label(0)
	if !ok || tld == "" {
		return false
	}
	_, found := t.records[tld]
	return found
}

// Resolve resolves host against the IANA TLD list without returning an error
// (PHP: TopLevelDomains::resolve).
func (t *TopLevelDomains) Resolve(host string) ResolvedDomain {
	res, err := t.GetIANADomain(host)
	if err == nil {
		return res
	}
	var resolveErr *ResolveError
	if errors.As(err, &resolveErr) {
		out, _ := ResolvedDomainFromUnknown(resolveErr.Domain, 0)
		return out
	}
	out, _ := ResolvedDomainFromUnknown(NullDomain(), 0)
	return out
}

// ResolveDomain resolves a pre-parsed Domain against the IANA TLD list without returning an error
// (PHP: TopLevelDomains::resolve(Domain)).
func (t *TopLevelDomains) ResolveDomain(d Domain) ResolvedDomain {
	res, err := t.GetIANADomainFor(d)
	if err == nil {
		return res
	}
	var resolveErr *ResolveError
	if errors.As(err, &resolveErr) {
		out, _ := ResolvedDomainFromUnknown(resolveErr.Domain, 0)
		return out
	}
	out, _ := ResolvedDomainFromUnknown(NullDomain(), 0)
	return out
}

// GetIANADomain resolves host strictly against the IANA TLD list (PHP: TopLevelDomains::getIANADomain).
func (t *TopLevelDomains) GetIANADomain(host string) (ResolvedDomain, error) {
	d, err := DomainFromIDNA2008(host)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return t.GetIANADomainFor(d)
}

// GetIANADomainFor resolves a pre-parsed Domain strictly against the IANA TLD list
// (PHP: TopLevelDomains::getIANADomain(Domain)).
func (t *TopLevelDomains) GetIANADomainFor(d Domain) (ResolvedDomain, error) {
	if err := ensureDomainValid(d); err != nil {
		return ResolvedDomain{}, err
	}
	if _, ok := d.Label(0); !ok {
		return ResolvedDomain{}, resolveUnresolvable(d)
	}
	if !t.containsDomainTLD(d) {
		return ResolvedDomain{}, resolveMissingSuffix(d, SuffixIANA)
	}
	return ResolvedDomainFromIANA(d)
}
