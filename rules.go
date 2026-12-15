package domainparser

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// DefaultMaxListBytes is the default byte limit when loading a PSL or IANA TLD list
	// from a reader, local file, or HTTP response (10 MiB).
	DefaultMaxListBytes int64 = 10 << 20
	// MaxAllowedListBytes is the upper ceiling allowed via WithMaxListBytes (64 MiB).
	MaxAllowedListBytes int64 = 64 << 20
	// MaxRuleCount bounds the maximum number of PSL rules parsed from a single list.
	MaxRuleCount = 200_000
	// MaxTLDCount bounds the maximum number of IANA TLDs parsed from a single list.
	MaxTLDCount = 50_000
)

// LoadOption configures bounded list loading from files or readers.
type LoadOption func(*loadConfig)

type loadConfig struct {
	maxBytes              int64
	requirePrivateSection bool
}

func resolveLoadConfig(opts []LoadOption) loadConfig {
	cfg := loadConfig{maxBytes: DefaultMaxListBytes}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.maxBytes <= 0 {
		cfg.maxBytes = DefaultMaxListBytes
	}
	if cfg.maxBytes > MaxAllowedListBytes {
		cfg.maxBytes = MaxAllowedListBytes
	}
	return cfg
}

// WithMaxListBytes overrides the maximum byte length accepted when reading a PSL or IANA list.
// Values above MaxAllowedListBytes are clamped to MaxAllowedListBytes.
func WithMaxListBytes(limit int64) LoadOption {
	return func(cfg *loadConfig) {
		if limit > 0 {
			cfg.maxBytes = limit
		}
	}
}

// WithRequirePrivateSection requires a parsed Public Suffix List to contain both closed ICANN
// and PRIVATE sections with at least one rule in each section.
func WithRequirePrivateSection(require bool) LoadOption {
	return func(cfg *loadConfig) {
		cfg.requirePrivateSection = require
	}
}

type trieNode struct {
	children   map[string]*trieNode
	isRule     bool
	exceptions map[string]struct{}
}

func newTrieNode() *trieNode {
	return &trieNode{}
}

func (n *trieNode) addChild(label string) *trieNode {
	if n.children == nil {
		n.children = make(map[string]*trieNode)
	}
	child, ok := n.children[label]
	if !ok {
		child = newTrieNode()
		n.children[label] = child
	}
	return child
}

func (n *trieNode) addException(label string) {
	if n.exceptions == nil {
		n.exceptions = make(map[string]struct{})
	}
	n.exceptions[label] = struct{}{}
}

// Rules is an immutable, concurrency-safe Mozilla Public Suffix List resolver
// implementing both ICANN and PRIVATE sections (PHP: Pdp\Rules / Pdp\PublicSuffixList).
type Rules struct {
	icann        *trieNode
	private      *trieNode
	icannCount   int
	privateCount int
}

// ParseRules parses a Public Suffix List from a string (PHP: Rules::fromString).
func ParseRules(content string) (*Rules, error) {
	return RulesFromString(content)
}

// RulesFromString parses a Public Suffix List from a string (PHP: Rules::fromString),
// enforcing DefaultMaxListBytes (or WithMaxListBytes) and optional load policies.
func RulesFromString(content string, opts ...LoadOption) (*Rules, error) {
	cfg := resolveLoadConfig(opts)
	if int64(len(content)) > cfg.maxBytes {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrListTooLarge,
			Source:   "string",
			Message:  fmt.Sprintf("public suffix list exceeds maximum size of %d bytes", cfg.maxBytes),
		}
	}
	return parseRulesBytesWithConfig([]byte(content), cfg)
}

// RulesFromReader reads and parses a Public Suffix List from r, enforcing DefaultMaxListBytes
// (or the bound configured via WithMaxListBytes).
func RulesFromReader(r io.Reader, opts ...LoadOption) (*Rules, error) {
	cfg := resolveLoadConfig(opts)
	raw, err := readBounded(r, cfg.maxBytes, "reader")
	if err != nil {
		return nil, err
	}
	return parseRulesBytesWithConfig(raw, cfg)
}

// RulesFromFile reads and parses a Public Suffix List from a local regular file path
// (PHP: Rules::fromPath), enforcing DefaultMaxListBytes (or WithMaxListBytes).
func RulesFromFile(path string, opts ...LoadOption) (*Rules, error) {
	cfg := resolveLoadConfig(opts)
	raw, err := readLocalFileBounded(path, cfg.maxBytes)
	if err != nil {
		return nil, err
	}
	return parseRulesBytesWithConfig(raw, cfg)
}

func readBounded(r io.Reader, maxBytes int64, source string) ([]byte, error) {
	if r == nil {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   source,
			Message:  fmt.Sprintf("%q: nil reader", source),
		}
	}
	limited := io.LimitReader(r, maxBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrInvalidURI,
			Source:   source,
			Message:  fmt.Sprintf("%q: failed to read resource: %v", source, err),
			Err:      err,
		}
	}
	if int64(len(raw)) > maxBytes {
		return nil, &LoadError{
			Category: ErrUnableToLoadResource,
			Cause:    ErrListTooLarge,
			Source:   source,
			Message:  fmt.Sprintf("%q: resource exceeds maximum size of %d bytes", source, maxBytes),
		}
	}
	return raw, nil
}

func parseRulesBytes(content []byte) (*Rules, error) {
	return parseRulesBytesWithConfig(content, loadConfig{maxBytes: DefaultMaxListBytes})
}

func parseRulesBytesWithConfig(content []byte, cfg loadConfig) (*Rules, error) {
	rules := &Rules{
		icann:   newTrieNode(),
		private: newTrieNode(),
	}

	section := SuffixUnknown
	var closedICANN, closedPrivate bool
	scanner := bufio.NewScanner(bytes.NewReader(content))
	// Allow lines up to 64 KiB for long comment lines while staying bounded.
	scanner.Buffer(make([]byte, 4096), 64*1024)

	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			continue
		}
		if next, ended, changed := detectPSLSection(line); changed {
			if ended == SuffixICANN {
				if section != SuffixICANN {
					return nil, &LoadError{
						Category: ErrUnableToLoadPublicSuffixList,
						Message:  "unexpected END ICANN DOMAINS marker without matching BEGIN",
					}
				}
				closedICANN = true
			} else if ended == SuffixPrivate {
				if section != SuffixPrivate {
					return nil, &LoadError{
						Category: ErrUnableToLoadPublicSuffixList,
						Message:  "unexpected END PRIVATE DOMAINS marker without matching BEGIN",
					}
				}
				closedPrivate = true
			} else if section != SuffixUnknown {
				return nil, &LoadError{
					Category: ErrUnableToLoadPublicSuffixList,
					Message:  "nested or unclosed PSL section marker",
				}
			}
			section = next
			continue
		}
		if section != SuffixICANN && section != SuffixPrivate {
			continue
		}
		if strings.HasPrefix(line, "//") {
			continue
		}
		// Per PSL formal specification, each rule line is read up to the first whitespace.
		if idx := strings.IndexAny(line, " \t"); idx >= 0 {
			line = line[:idx]
		}
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}

		root := rules.icann
		if section == SuffixPrivate {
			root = rules.private
		}
		if rules.icannCount+rules.privateCount >= MaxRuleCount {
			return nil, &LoadError{
				Category: ErrUnableToLoadPublicSuffixList,
				Cause:    ErrListTooLarge,
				Message:  fmt.Sprintf("public suffix list exceeds maximum of %d rules", MaxRuleCount),
			}
		}
		if err := insertPSLRule(root, line); err != nil {
			return nil, err
		}
		if section == SuffixICANN {
			rules.icannCount++
		} else {
			rules.privateCount++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, &LoadError{
			Category: ErrUnableToLoadPublicSuffixList,
			Message:  fmt.Sprintf("failed to scan public suffix list: %v", err),
			Err:      err,
		}
	}
	if section != SuffixUnknown {
		return nil, &LoadError{
			Category: ErrUnableToLoadPublicSuffixList,
			Message:  "truncated public suffix list: unclosed section at EOF",
		}
	}
	if rules.icannCount+rules.privateCount == 0 {
		return nil, &LoadError{
			Category: ErrUnableToLoadPublicSuffixList,
			Message:  "public suffix list contains no rules",
		}
	}
	if cfg.requirePrivateSection {
		if !closedICANN || rules.icannCount == 0 || !closedPrivate || rules.privateCount == 0 {
			return nil, &LoadError{
				Category: ErrUnableToLoadPublicSuffixList,
				Message:  "incomplete public suffix list: both closed ICANN and PRIVATE sections with rules are required",
			}
		}
	}

	return rules, nil
}

func detectPSLSection(line string) (next SuffixSection, ended SuffixSection, changed bool) {
	if !strings.HasPrefix(line, "// ===") {
		return SuffixUnknown, SuffixUnknown, false
	}
	switch {
	case strings.HasPrefix(line, "// ===BEGIN ICANN DOMAINS==="):
		return SuffixICANN, SuffixUnknown, true
	case strings.HasPrefix(line, "// ===END ICANN DOMAINS==="):
		return SuffixUnknown, SuffixICANN, true
	case strings.HasPrefix(line, "// ===BEGIN PRIVATE DOMAINS==="):
		return SuffixPrivate, SuffixUnknown, true
	case strings.HasPrefix(line, "// ===END PRIVATE DOMAINS==="):
		return SuffixUnknown, SuffixPrivate, true
	default:
		return SuffixUnknown, SuffixUnknown, false
	}
}

func insertPSLRule(root *trieNode, rawRule string) error {
	isException := strings.HasPrefix(rawRule, "!")
	ruleBody := rawRule
	if isException {
		ruleBody = rawRule[1:]
	}
	if ruleBody == "" || strings.HasPrefix(ruleBody, ".") || strings.HasSuffix(ruleBody, ".") {
		return invalidPSLRuleError(rawRule, nil)
	}

	parts := strings.Split(ruleBody, ".")
	if len(parts) > MaxLabels {
		return invalidPSLRuleError(rawRule, nil)
	}

	// Canonicalize each label per PSL formal algorithm: lowercase ASCII Punycode via IDNA2008.
	// Per the PSL format specification, wildcards ("*") are permitted only as the single
	// leftmost label (index 0) and never in exception rules.
	canonical := make([]string, len(parts))
	for i, part := range parts {
		if part == "" {
			return invalidPSLRuleError(rawRule, nil)
		}
		if part == "*" {
			if isException || i != 0 {
				return invalidPSLRuleError(rawRule, nil)
			}
			canonical[i] = "*"
			continue
		}
		if strings.ContainsRune(part, '*') {
			return invalidPSLRuleError(rawRule, nil)
		}
		info, err := idnaToASCII(part, IDNA2008)
		if err != nil {
			return invalidPSLRuleError(rawRule, err)
		}
		lbl := info.Result()
		if lbl == "" || len(lbl) > MaxLabelBytes || strings.ContainsRune(lbl, '.') || hasURIDelimiter(lbl) {
			return invalidPSLRuleError(rawRule, nil)
		}
		canonical[i] = lbl
	}

	// Walk labels right-to-left (TLD first).
	node := root
	for i := len(canonical) - 1; i >= 0; i-- {
		lbl := canonical[i]
		if i == 0 && isException {
			node.addException(lbl)
			return nil
		}
		node = node.addChild(lbl)
	}
	node.isRule = true
	return nil
}

func invalidPSLRuleError(rule string, cause error) error {
	return &LoadError{
		Category: ErrUnableToLoadPublicSuffixList,
		Source:   rule,
		Message:  fmt.Sprintf("the rule %q could not be processed because it is invalid", rule),
		Err:      cause,
	}
}

// ICANNRuleCount returns the number of rules parsed from the ICANN section.
func (r *Rules) ICANNRuleCount() int {
	if r == nil {
		return 0
	}
	return r.icannCount
}

// PrivateRuleCount returns the number of rules parsed from the PRIVATE section.
func (r *Rules) PrivateRuleCount() int {
	if r == nil {
		return 0
	}
	return r.privateCount
}

// Resolve resolves host against both ICANN and PRIVATE sections, never returning an error
// (PHP: Rules::resolve). If host has invalid syntax, a null ResolvedDomain with an unknown
// null suffix is returned. If host cannot be resolved (e.g. a bare TLD), the returned
// ResolvedDomain preserves the domain with a null unknown suffix.
func (r *Rules) Resolve(host string) ResolvedDomain {
	res, err := r.GetCookieDomain(host)
	if err == nil {
		return res
	}
	var resolveErr *ResolveError
	if errors.As(err, &resolveErr) {
		out, _ := ResolvedDomainFromUnknown(resolveErr.Domain, 0)
		return out.withOrigin(r, SuffixUnknown)
	}
	out, _ := ResolvedDomainFromUnknown(NullDomain(), 0)
	return out.withOrigin(r, SuffixUnknown)
}

// ResolveDomain resolves a pre-parsed Domain against both ICANN and PRIVATE sections
// without returning an error (PHP: Rules::resolve(Domain)).
func (r *Rules) ResolveDomain(d Domain) ResolvedDomain {
	res, err := r.GetCookieDomainFor(d)
	if err == nil {
		return res
	}
	var resolveErr *ResolveError
	if errors.As(err, &resolveErr) {
		out, _ := ResolvedDomainFromUnknown(resolveErr.Domain, 0)
		return out.withOrigin(r, SuffixUnknown)
	}
	out, _ := ResolvedDomainFromUnknown(NullDomain(), 0)
	return out.withOrigin(r, SuffixUnknown)
}

// GetCookieDomain resolves host against ICANN, PRIVATE, and fallback unknown rules
// (PHP: Rules::getCookieDomain). It returns SyntaxError on invalid hostnames and
// ResolveError when the host has no registrable domain (e.g. a bare TLD or suffix).
func (r *Rules) GetCookieDomain(host string) (ResolvedDomain, error) {
	d, err := DomainFromIDNA2008(host)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return r.GetCookieDomainFor(d)
}

// GetCookieDomainFor resolves a pre-parsed Domain in cookie-domain mode
// (PHP: Rules::getCookieDomain(Domain)).
func (r *Rules) GetCookieDomainFor(d Domain) (ResolvedDomain, error) {
	if err := ensureDomainValid(d); err != nil {
		return ResolvedDomain{}, err
	}
	suffixLen, section, err := r.resolveSuffix(d, SuffixUnknown)
	if err != nil {
		return ResolvedDomain{}, err
	}
	var out ResolvedDomain
	switch section {
	case SuffixICANN:
		out, err = ResolvedDomainFromICANN(d, suffixLen)
	case SuffixPrivate:
		out, err = ResolvedDomainFromPrivate(d, suffixLen)
	default:
		out, err = ResolvedDomainFromUnknown(d, suffixLen)
	}
	if err != nil {
		return ResolvedDomain{}, err
	}
	return out.withOrigin(r, SuffixUnknown), nil
}

// GetICANNDomain resolves host strictly against the ICANN section of the PSL
// (PHP: Rules::getICANNDomain). Do not use GetICANNDomain for cookie scoping or tenant
// isolation on platforms listed in the PRIVATE section (such as github.io); use
// GetCookieDomain instead.
func (r *Rules) GetICANNDomain(host string) (ResolvedDomain, error) {
	d, err := DomainFromIDNA2008(host)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return r.GetICANNDomainFor(d)
}

// GetICANNDomainFor resolves a pre-parsed Domain strictly against the ICANN section
// (PHP: Rules::getICANNDomain(Domain)).
func (r *Rules) GetICANNDomainFor(d Domain) (ResolvedDomain, error) {
	if err := ensureDomainValid(d); err != nil {
		return ResolvedDomain{}, err
	}
	suffixLen, section, err := r.resolveSuffix(d, SuffixICANN)
	if err != nil {
		return ResolvedDomain{}, err
	}
	if section != SuffixICANN {
		return ResolvedDomain{}, resolveMissingSuffix(d, SuffixICANN)
	}
	out, err := ResolvedDomainFromICANN(d, suffixLen)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return out.withOrigin(r, SuffixICANN), nil
}

// GetPrivateDomain resolves host strictly against the PRIVATE section of the PSL
// (PHP: Rules::getPrivateDomain).
func (r *Rules) GetPrivateDomain(host string) (ResolvedDomain, error) {
	d, err := DomainFromIDNA2008(host)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return r.GetPrivateDomainFor(d)
}

// GetPrivateDomainFor resolves a pre-parsed Domain strictly against the PRIVATE section
// (PHP: Rules::getPrivateDomain(Domain)).
func (r *Rules) GetPrivateDomainFor(d Domain) (ResolvedDomain, error) {
	if err := ensureDomainValid(d); err != nil {
		return ResolvedDomain{}, err
	}
	suffixLen, section, err := r.resolveSuffix(d, SuffixPrivate)
	if err != nil {
		return ResolvedDomain{}, err
	}
	if section != SuffixPrivate {
		return ResolvedDomain{}, resolveMissingSuffix(d, SuffixPrivate)
	}
	out, err := ResolvedDomainFromPrivate(d, suffixLen)
	if err != nil {
		return ResolvedDomain{}, err
	}
	return out.withOrigin(r, SuffixPrivate), nil
}

func ensureDomainValid(d Domain) error {
	if d.IsNull() {
		return resolveUnresolvable(d)
	}
	// Reject canonical and WHATWG browser IPv4 forms unconditionally at the resolver boundary,
	// regardless of whether d came from DomainFrom* or RegisteredNameFrom*.
	if isWHATWGIPv4(d.value) {
		return syntaxUnsupportedType(d.value)
	}
	return nil
}

type pslMatch struct {
	suffixLen   int
	ruleLen     int
	isException bool
}

func (m pslMatch) matched() bool {
	return m.ruleLen > 0
}

func (r *Rules) resolveSuffix(d Domain, requested SuffixSection) (int, SuffixSection, error) {
	if r == nil {
		return 1, SuffixUnknown, nil
	}
	base := d.WithoutRootLabel()
	if base.IsNull() {
		return 0, SuffixUnknown, resolveUnresolvable(d)
	}
	asciiDomain, err := base.ToASCII()
	if err != nil {
		return 0, SuffixUnknown, err
	}
	if isWHATWGIPv4(asciiDomain.String()) {
		return 0, SuffixUnknown, syntaxUnsupportedType(asciiDomain.String())
	}
	labels := asciiDomain.Labels()
	if len(labels) == 0 {
		return 0, SuffixUnknown, resolveUnresolvable(d)
	}

	icann := matchPSLTrie(r.icann, labels)
	if requested == SuffixICANN {
		if !icann.matched() || icann.suffixLen < 1 {
			return 1, SuffixUnknown, nil
		}
		return icann.suffixLen, SuffixICANN, nil
	}

	priv := matchPSLTrie(r.private, labels)
	if !icann.matched() && !priv.matched() {
		// Implicit PSL rule #2: if no rules match, the prevailing rule is "*" (1-label unknown suffix).
		return 1, SuffixUnknown, nil
	}
	if !icann.matched() {
		if priv.suffixLen < 1 {
			return 1, SuffixUnknown, nil
		}
		return priv.suffixLen, SuffixPrivate, nil
	}
	if !priv.matched() {
		if icann.suffixLen < 1 {
			return 1, SuffixUnknown, nil
		}
		return icann.suffixLen, SuffixICANN, nil
	}

	// Both sections matched: apply the Mozilla PSL Formal Algorithm across sections.
	// 1. Any matching exception rule prevails over non-exception rules.
	// 2. Otherwise, the rule with the most labels prevails.
	if icann.isException && !priv.isException {
		return icann.suffixLen, SuffixICANN, nil
	}
	if priv.isException && !icann.isException {
		return priv.suffixLen, SuffixPrivate, nil
	}
	if priv.ruleLen > icann.ruleLen {
		return priv.suffixLen, SuffixPrivate, nil
	}
	return icann.suffixLen, SuffixICANN, nil
}

// matchPSLTrie implements the Mozilla Public Suffix List Formal Algorithm over a trie:
//   - Any matching exception rule takes priority over all non-exception rules, and its
//     prevailing suffix length is (exception_rule_labels - 1).
//   - Otherwise, the matching rule (exact or wildcard) with the greatest number of labels wins.
//   - Intermediate trie nodes without isRule == true never match as a public suffix.
func matchPSLTrie(root *trieNode, reversedLabels []string) pslMatch {
	if root == nil || len(reversedLabels) == 0 {
		return pslMatch{}
	}

	bestRule := 0
	bestException := 0

	var walk func(node *trieNode, depth int)
	walk = func(node *trieNode, depth int) {
		if depth >= len(reversedLabels) {
			return
		}
		lbl := reversedLabels[depth]
		nextDepth := depth + 1

		if node.exceptions != nil {
			if _, ok := node.exceptions[lbl]; ok {
				if nextDepth > bestException {
					bestException = nextDepth
				}
			}
		}

		if node.children == nil {
			return
		}

		if exact, ok := node.children[lbl]; ok {
			if exact.isRule && nextDepth > bestRule {
				bestRule = nextDepth
			}
			walk(exact, nextDepth)
		}

		if wild, ok := node.children["*"]; ok {
			if wild.isRule && nextDepth > bestRule {
				bestRule = nextDepth
			}
			walk(wild, nextDepth)
		}
	}

	walk(root, 0)

	if bestException > 0 {
		return pslMatch{suffixLen: bestException - 1, ruleLen: bestException, isException: true}
	}
	if bestRule > 0 {
		return pslMatch{suffixLen: bestRule, ruleLen: bestRule, isException: false}
	}
	return pslMatch{}
}
