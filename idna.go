package domainparser

import (
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// IDNAMode selects the UTS #46 conversion profile (PHP: Domain::fromIDNA2008 / Domain::fromIDNA2003).
type IDNAMode uint8

const (
	// IDNA2008 uses non-transitional UTS #46 processing with STD3 ASCII rules,
	// BiDi validation, and CONTEXTJ joiner checks (default, matching PHP's IDNA2008).
	IDNA2008 IDNAMode = iota
	// IDNA2003 uses transitional UTS #46 processing (matching PHP's IDNA2003).
	IDNA2003
)

// String returns the mode name ("IDNA2008" or "IDNA2003").
func (m IDNAMode) String() string {
	if m == IDNA2003 {
		return "IDNA2003"
	}
	return "IDNA2008"
}

// Bounds enforced on untrusted hostnames and fetched lists.
const (
	// MaxLabelBytes is the RFC 1035 / UTS #46 maximum byte length of a single DNS label.
	MaxLabelBytes = 63
	// MaxDomainBytes is the RFC 1035 maximum byte length of a relative DNS hostname
	// (254 with a trailing root dot).
	MaxDomainBytes = 253
	// MaxLabels is the maximum number of non-root DNS labels in a hostname.
	MaxLabels = 127
	// MaxRawInputBytes caps raw input length before percent-decoding and IDNA processing
	// to bound CPU and allocation work on untrusted input.
	MaxRawInputBytes = 1024
)

// IDNA error flags matching PHP Pdp\Idna::ERROR_* constants (ICU uidna_8h.h bitmask).
const (
	IDNAErrorEmptyLabel           uint32 = 1 << 0
	IDNAErrorLabelTooLong         uint32 = 1 << 1
	IDNAErrorDomainNameTooLong    uint32 = 1 << 2
	IDNAErrorLeadingHyphen        uint32 = 1 << 3
	IDNAErrorTrailingHyphen       uint32 = 1 << 4
	IDNAErrorHyphen34             uint32 = 1 << 5
	IDNAErrorLeadingCombiningMark uint32 = 1 << 6
	IDNAErrorDisallowed           uint32 = 1 << 7
	IDNAErrorPunycode             uint32 = 1 << 8
	IDNAErrorLabelHasDot          uint32 = 1 << 9
	IDNAErrorInvalidACELabel      uint32 = 1 << 10
	IDNAErrorBidi                 uint32 = 1 << 11
	IDNAErrorContextJ             uint32 = 1 << 12
	IDNAErrorContextOPunctuation  uint32 = 1 << 13
	IDNAErrorContextODigits       uint32 = 1 << 14
)

var idnaErrorDescriptions = map[uint32]string{
	IDNAErrorEmptyLabel:           "a non-final domain name label (or the whole domain name) is empty",
	IDNAErrorLabelTooLong:         "a domain name label is longer than 63 bytes",
	IDNAErrorDomainNameTooLong:    "a domain name is longer than 255 bytes in its storage form",
	IDNAErrorLeadingHyphen:        "a label starts with a hyphen-minus (\"-\")",
	IDNAErrorTrailingHyphen:       "a label ends with a hyphen-minus (\"-\")",
	IDNAErrorHyphen34:             "a label contains hyphen-minus (\"-\") in the third and fourth positions",
	IDNAErrorLeadingCombiningMark: "a label starts with a combining mark",
	IDNAErrorDisallowed:           "a label or domain name contains disallowed characters",
	IDNAErrorPunycode:             "a label starts with \"xn--\" but does not contain valid Punycode",
	IDNAErrorLabelHasDot:          "a label contains a dot=full stop",
	IDNAErrorInvalidACELabel:      "an ACE label does not contain a valid label string",
	IDNAErrorBidi:                 "a label does not meet the IDNA BiDi requirements (for right-to-left characters)",
	IDNAErrorContextJ:             "a label does not meet the IDNA CONTEXTJ requirements",
	IDNAErrorContextOPunctuation:  "a label does not meet the IDNA CONTEXTO requirements for punctuation characters",
	IDNAErrorContextODigits:       "a label does not meet the IDNA CONTEXTO requirements for digits",
}

// IDNAInfo carries metadata from a UTS #46 conversion (PHP: Pdp\IdnaInfo).
type IDNAInfo struct {
	result                  string
	isTransitionalDifferent bool
	errors                  uint32
}

// Result returns the converted domain string.
func (i IDNAInfo) Result() string { return i.result }

// IsTransitionalDifferent reports whether transitional and non-transitional processing differ.
func (i IDNAInfo) IsTransitionalDifferent() bool { return i.isTransitionalDifferent }

// Errors returns the ICU-compatible IDNA error bitmask (0 on success).
func (i IDNAInfo) Errors() uint32 { return i.errors }

// Error returns the human-readable description for a single error flag if present.
func (i IDNAInfo) Error(flag uint32) (string, bool) {
	if i.errors&flag == 0 {
		return "", false
	}
	desc, ok := idnaErrorDescriptions[flag]
	return desc, ok
}

// ErrorList returns a copy of the active error flag descriptions.
func (i IDNAInfo) ErrorList() map[uint32]string {
	out := make(map[uint32]string)
	for flag, desc := range idnaErrorDescriptions {
		if i.errors&flag != 0 {
			out[flag] = desc
		}
	}
	return out
}

var (
	idna2008ASCIIProfile = idna.New(
		idna.MapForLookup(),
		idna.Transitional(false),
		idna.StrictDomainName(true),
		idna.BidiRule(),
		idna.CheckJoiners(true),
		idna.CheckHyphens(true),
		idna.ValidateLabels(true),
		idna.VerifyDNSLength(true),
	)
	idna2008UnicodeProfile = idna.New(
		idna.MapForLookup(),
		idna.Transitional(false),
		idna.StrictDomainName(true),
		idna.BidiRule(),
		idna.CheckJoiners(true),
		idna.CheckHyphens(true),
		idna.ValidateLabels(true),
	)
	idna2003ASCIIProfile = idna.New(
		idna.MapForLookup(),
		idna.Transitional(true),
		idna.ValidateLabels(true),
		idna.VerifyDNSLength(true),
	)
	idna2003UnicodeProfile = idna.New(
		idna.MapForLookup(),
		idna.Transitional(true),
		idna.ValidateLabels(true),
	)
)

// decodeNonASCIIPercent decodes %HH sequences ONLY when every encoded byte is non-ASCII (>= 0x80)
// and forms valid UTF-8, rejecting percent-encoded ASCII bytes (such as %2e, %2f, %00, %20) and
// malformed % sequences to prevent delimiter smuggling.
func decodeNonASCIIPercent(s string) (string, bool) {
	if !strings.ContainsRune(s, '%') {
		return s, true
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) {
				return "", false
			}
			hi, ok1 := fromHex(s[i+1])
			lo, ok2 := fromHex(s[i+2])
			if !ok1 || !ok2 {
				return "", false
			}
			val := hi<<4 | lo
			if val < 0x80 {
				return "", false
			}
			b.WriteByte(val)
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	out := b.String()
	if !utf8.ValidString(out) {
		return "", false
	}
	return out, true
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func hasNonASCIIOrControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7f {
			return true
		}
	}
	return false
}

func hasURIDelimiter(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ':', '/', '?', '#', '[', ']', '@', ' ':
			return true
		}
	}
	return false
}

func isIPv4(s string) bool {
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is4()
}

// isWHATWGIPv4 reports whether s matches a canonical IPv4 address or triggers the
// WHATWG URL Standard "ends in a number" IPv4 host rule (such as 127.0.0.1, 127.0.0.1.,
// 127.1, 0177.0.0.1, 0x7f.0.0.1, 0x7f.0x, 2130706433, or foo.123).
// See https://url.spec.whatwg.org/#ends-in-a-number-checker and #ipv4-parser.
func isWHATWGIPv4(s string) bool {
	if s == "" {
		return false
	}
	core := strings.TrimSuffix(s, ".")
	if core == "" {
		return false
	}
	if addr, err := netip.ParseAddr(core); err == nil && addr.Is4() {
		return true
	}
	lastDot := strings.LastIndexByte(core, '.')
	last := core
	if lastDot >= 0 {
		last = core[lastDot+1:]
	}
	if last == "" {
		return false
	}
	if isAllASCIIDigits(last) {
		return true
	}
	_, ok := parseWHATWGIPv4Number(last)
	return ok
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseWHATWGIPv4Number(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	radix := uint64(10)
	digits := s
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		radix = 16
		digits = s[2:]
		if digits == "" {
			return 0, true // WHATWG treats bare "0x" as 0
		}
	} else if len(s) >= 2 && s[0] == '0' {
		radix = 8
		digits = s[1:]
	}
	var val uint64
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case radix == 16 && c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case radix == 16 && c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, false
		}
		if d >= radix {
			return 0, false
		}
		if val > (1<<32-1-d)/radix {
			return 0, false
		}
		val = val*radix + d
	}
	return val, true
}

// isValidASCIIHost validates pure ASCII hostnames against RFC 1035/3986 bounds.
// It rejects empty labels (leading dot, consecutive dots), control characters,
// labels > 63 bytes, > 127 non-root labels, and total host length > 253 (254 with trailing dot).
func isValidASCIIHost(s string) bool {
	if s == "" {
		return false
	}
	hasTrailingDot := strings.HasSuffix(s, ".")
	core := s
	if hasTrailingDot {
		core = s[:len(s)-1]
		if core == "" {
			return false
		}
	}
	if len(core) > MaxDomainBytes {
		return false
	}
	labelCount := 0
	start := 0
	for i := 0; i <= len(core); i++ {
		if i == len(core) || core[i] == '.' {
			label := core[start:i]
			if len(label) == 0 || len(label) > MaxLabelBytes {
				return false
			}
			labelCount++
			if labelCount > MaxLabels {
				return false
			}
			if !isValidASCIILabel(label) {
				return false
			}
			start = i + 1
		}
	}
	return true
}

func isValidASCIILabel(label string) bool {
	if len(label) == 0 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	// Reject "--" in positions 3-4 except for valid ACE "xn--" prefix.
	if len(label) >= 4 && label[2] == '-' && label[3] == '-' && !strings.EqualFold(label[:4], "xn--") {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
		case c == '-':
		default:
			return false
		}
	}
	return true
}

// hasDisallowedMixedScript enforces the UTS #39 Highly Restrictive mixed-script profile
// on a single label:
//   - Any single non-Common/non-Inherited script is allowed.
//   - Japanese (Latin + Han + Hiragana + Katakana), Chinese (Latin + Han + Bopomofo),
//     and Korean (Latin + Han + Hangul) combinations are allowed.
//   - All other multi-script combinations (e.g. Latin + Cyrillic or Latin + Greek) are rejected.
func hasDisallowedMixedScript(label string) bool {
	if label == "" {
		return false
	}
	var (
		hasLatin    bool
		hasHan      bool
		hasHiragana bool
		hasKatakana bool
		hasHangul   bool
		hasBopomofo bool
		otherScript *unicode.RangeTable
		otherCount  int
	)

	for _, r := range label {
		if r < 0x80 {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				hasLatin = true
			}
			continue
		}
		if unicode.Is(unicode.Common, r) || unicode.Is(unicode.Inherited, r) {
			continue
		}
		switch {
		case unicode.Is(unicode.Latin, r):
			hasLatin = true
		case unicode.Is(unicode.Han, r):
			hasHan = true
		case unicode.Is(unicode.Hiragana, r):
			hasHiragana = true
		case unicode.Is(unicode.Katakana, r):
			hasKatakana = true
		case unicode.Is(unicode.Hangul, r):
			hasHangul = true
		case unicode.Is(unicode.Bopomofo, r):
			hasBopomofo = true
		default:
			rt := findUnicodeScript(r)
			if rt == nil {
				continue
			}
			if otherScript == nil {
				otherScript = rt
				otherCount = 1
			} else if otherScript != rt {
				return true
			}
		}
	}

	if otherCount > 0 {
		// Any non-CJK/non-Latin script cannot mix with Latin, CJK, or another script.
		return hasLatin || hasHan || hasHiragana || hasKatakana || hasHangul || hasBopomofo
	}

	// Check UTS #39 Highly Restrictive CJK + Latin profiles.
	if hasHiragana || hasKatakana {
		return hasHangul || hasBopomofo
	}
	if hasHangul {
		return hasBopomofo
	}
	return false
}

func findUnicodeScript(r rune) *unicode.RangeTable {
	for _, rt := range unicode.Scripts {
		if rt == unicode.Common || rt == unicode.Inherited {
			continue
		}
		if unicode.Is(rt, r) {
			return rt
		}
	}
	return nil
}

func validateDomainScripts(unicodeDomain string) bool {
	core := strings.TrimSuffix(unicodeDomain, ".")
	if core == "" {
		return true
	}
	for _, lbl := range strings.Split(core, ".") {
		if hasDisallowedMixedScript(lbl) {
			return false
		}
	}
	return true
}

func validateDNSBounds(ascii string) error {
	if ascii == "" {
		return syntaxMalformed(ascii)
	}
	core := strings.TrimSuffix(ascii, ".")
	if core == "" || len(core) > MaxDomainBytes {
		return syntaxMalformed(ascii)
	}
	labels := strings.Split(core, ".")
	if len(labels) > MaxLabels {
		return syntaxMalformed(ascii)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > MaxLabelBytes {
			return syntaxMalformed(ascii)
		}
	}
	return nil
}

// IDNAToASCII converts domain to its UTS #46 ASCII (Punycode) representation using mode
// (PHP: Pdp\Idna::toAscii).
func IDNAToASCII(domain string, mode IDNAMode) (IDNAInfo, error) {
	return idnaToASCII(domain, mode)
}

// IDNAToUnicode converts domain to its UTS #46 Unicode representation using mode
// (PHP: Pdp\Idna::toUnicode). Like PHP, it never fails; invalid ACE labels stay in ASCII.
func IDNAToUnicode(domain string, mode IDNAMode) IDNAInfo {
	return idnaToUnicode(domain, mode)
}

func idnaToASCII(domain string, mode IDNAMode) (IDNAInfo, error) {
	if len(domain) > MaxRawInputBytes {
		return IDNAInfo{}, syntaxMalformed(domain)
	}
	decoded, ok := decodeNonASCIIPercent(domain)
	if !ok || !utf8.ValidString(decoded) {
		return IDNAInfo{}, syntaxMalformed(domain)
	}
	if !hasNonASCIIOrControl(decoded) {
		lower := strings.ToLower(decoded)
		if strings.ContainsRune(lower, 0x7f) || !isValidASCIIHost(lower) {
			flags := classifyIDNAError(lower, nil)
			return IDNAInfo{}, syntaxIDNA(lower, &IDNAInfo{result: lower, errors: flags}, nil)
		}
		if strings.Contains(lower, "xn--") {
			profile := idna2008ASCIIProfile
			uniProfile := idna2008UnicodeProfile
			if mode == IDNA2003 {
				profile = idna2003ASCIIProfile
				uniProfile = idna2003UnicodeProfile
			}
			res, err := profile.ToASCII(lower)
			if err != nil {
				flags := classifyIDNAError(lower, err)
				return IDNAInfo{}, syntaxIDNA(lower, &IDNAInfo{result: res, errors: flags}, err)
			}
			lowerRes := strings.ToLower(res)
			decodedUni, uErr := uniProfile.ToUnicode(lowerRes)
			if uErr != nil || !utf8.ValidString(decodedUni) || hasURIDelimiter(decodedUni) || hasControlChar(decodedUni) || !validateDomainScripts(decodedUni) {
				return IDNAInfo{}, syntaxIDNA(lower, &IDNAInfo{result: lowerRes, errors: IDNAErrorDisallowed}, uErr)
			}
			return IDNAInfo{result: lowerRes}, nil
		}
		return IDNAInfo{result: lower}, nil
	}

	profile := idna2008ASCIIProfile
	uniProfile := idna2008UnicodeProfile
	otherProfile := idna2003ASCIIProfile
	if mode == IDNA2003 {
		profile = idna2003ASCIIProfile
		uniProfile = idna2003UnicodeProfile
		otherProfile = idna2008ASCIIProfile
	}
	res, err := profile.ToASCII(decoded)
	if err != nil {
		flags := classifyIDNAError(decoded, err)
		info := &IDNAInfo{result: res, errors: flags}
		return IDNAInfo{}, syntaxIDNA(decoded, info, err)
	}
	if err := validateDNSBounds(res); err != nil {
		info := &IDNAInfo{result: res, errors: IDNAErrorDomainNameTooLong}
		return IDNAInfo{}, syntaxIDNA(decoded, info, err)
	}
	// Reject any control/non-ASCII leak after conversion.
	if hasNonASCIIOrControl(res) || strings.ContainsRune(res, 0x7f) {
		info := &IDNAInfo{result: res, errors: IDNAErrorDisallowed}
		return IDNAInfo{}, syntaxIDNA(decoded, info, nil)
	}
	lowerRes := strings.ToLower(res)
	decodedUni, uErr := uniProfile.ToUnicode(lowerRes)
	if uErr != nil || !utf8.ValidString(decodedUni) || hasURIDelimiter(decodedUni) || hasControlChar(decodedUni) || !validateDomainScripts(decodedUni) {
		info := &IDNAInfo{result: lowerRes, errors: IDNAErrorDisallowed}
		return IDNAInfo{}, syntaxIDNA(decoded, info, uErr)
	}
	otherRes, otherErr := otherProfile.ToASCII(decoded)
	transDiff := otherErr != nil || strings.ToLower(otherRes) != lowerRes
	return IDNAInfo{result: lowerRes, isTransitionalDifferent: transDiff}, nil
}

// idnaToUnicode mirrors PHP Idna::toUnicode: it never returns an error;
// if conversion fails, exceeds MaxRawInputBytes, violates mixed-script policy, or fails
// round-trip ASCII safety, it returns the input domain unchanged.
func idnaToUnicode(domain string, mode IDNAMode) IDNAInfo {
	if len(domain) > MaxRawInputBytes {
		return IDNAInfo{result: domain}
	}
	if !strings.Contains(domain, "xn--") {
		return IDNAInfo{result: domain}
	}
	profile := idna2008UnicodeProfile
	asciiProfile := idna2008ASCIIProfile
	if mode == IDNA2003 {
		profile = idna2003UnicodeProfile
		asciiProfile = idna2003ASCIIProfile
	}
	res, err := profile.ToUnicode(domain)
	if err != nil || !utf8.ValidString(res) {
		return IDNAInfo{result: domain}
	}
	if hasURIDelimiter(res) || hasControlChar(res) || !validateDomainScripts(res) {
		return IDNAInfo{result: domain}
	}
	// Verify round-trip safety: re-encoding must match the lowercased ASCII input.
	roundTrip, err := asciiProfile.ToASCII(res)
	if err != nil || !strings.EqualFold(roundTrip, domain) {
		return IDNAInfo{result: domain}
	}
	return IDNAInfo{result: res}
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func classifyIDNAError(input string, err error) uint32 {
	var flags uint32
	if err != nil {
		msg := strings.ToLower(err.Error())
		switch {
		case strings.Contains(msg, "disallowed rune"):
			flags |= IDNAErrorDisallowed
		case strings.Contains(msg, "punycode"):
			flags |= IDNAErrorPunycode
		case strings.Contains(msg, "bidi"):
			flags |= IDNAErrorBidi
		case strings.Contains(msg, "joiner") || strings.Contains(msg, "context"):
			flags |= IDNAErrorContextJ
		}
	}

	if input == "" {
		return flags | IDNAErrorEmptyLabel
	}
	core := strings.TrimSuffix(input, ".")
	if core == "" {
		return flags | IDNAErrorEmptyLabel
	}
	if len(core) > MaxDomainBytes {
		flags |= IDNAErrorDomainNameTooLong
	}
	for _, lbl := range strings.Split(core, ".") {
		if lbl == "" {
			flags |= IDNAErrorEmptyLabel
			continue
		}
		if len(lbl) > MaxLabelBytes {
			flags |= IDNAErrorLabelTooLong
		}
		if strings.HasPrefix(lbl, "-") {
			flags |= IDNAErrorLeadingHyphen
		}
		if strings.HasSuffix(lbl, "-") {
			flags |= IDNAErrorTrailingHyphen
		}
		if len(lbl) >= 4 && lbl[2] == '-' && lbl[3] == '-' && !strings.EqualFold(lbl[:4], "xn--") {
			flags |= IDNAErrorHyphen34
		}
		if r, _ := utf8.DecodeRuneInString(lbl); r != utf8.RuneError && (unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Me, r)) {
			flags |= IDNAErrorLeadingCombiningMark
		}
		if strings.ContainsRune(lbl, '\u200c') || strings.ContainsRune(lbl, '\u200d') {
			flags |= IDNAErrorContextJ
		}
		if hasRTLRune(lbl) {
			flags |= IDNAErrorBidi
		}
	}
	if flags == 0 {
		flags = IDNAErrorDisallowed
	}
	return flags
}

func hasRTLRune(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hebrew, unicode.Arabic, unicode.Syriac, unicode.Thaana, unicode.Nko) {
			return true
		}
	}
	return false
}
