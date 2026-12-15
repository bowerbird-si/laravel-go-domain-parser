# Threat model

`laravel-go-domain-parser` parses untrusted hostnames against the Mozilla Public Suffix List (ICANN and PRIVATE sections) and the IANA Root Zone Top-Level Domain list. Applications rely on the resolved registrable domain and suffix for HTTP cookie scoping, CORS origin checks, and multi-tenant isolation.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`laraveldomainparser.Config`, list URIs, cache store, refresh interval, `MaxListBytes`) | Hostnames submitted by HTTP clients, users, `Host`/`Origin` headers, email addresses, and form fields |
| Bundled PSL and IANA snapshots verified by `data/MANIFEST.json` SHA-256 checksums | Remote PSL and IANA HTTP responses, local override files, and cached payloads read back from shared cache stores |

Adversaries:

- A remote client submitting crafted hostnames designed to broaden cookie scope or cross tenant boundaries: bare public suffixes with or without trailing dots (`com.`, `co.uk.`, `github.io.`), overlapping wildcard suffixes (`tenant.app.mtls.run.app`), non-ASCII dot equivalents (`evil。github。io`), percent-encoded delimiters (`evil%2f.example.com`, `evil%00.example.com`), BiDi/CONTEXTJ spoofing sequences, malformed Punycode, IPv4/IPv6 literals, or oversized inputs to exhaust CPU/memory.
- A compromised or misconfigured remote list endpoint or poisoned cache entry supplying oversized responses, plain HTTP downgrade redirects, invalid UTF-8, or malformed PSL/IANA rules.

## Assets

- **Cookie and tenant boundary integrity:** a bare public suffix (including absolute forms like `com.` or `github.io.`), a malformed hostname, an IP literal, or a mixed-script/BiDi-invalid hostname must never resolve to a registrable domain or to a broader registrable domain than the most specific matching PSL rule permits.
- **Availability and bounded resource use:** parsing untrusted hostnames and loading or fetching PSL/IANA lists must run in bounded time and memory.
- **Cache and refresh safety:** a failed or invalid remote fetch must not evict or corrupt an existing valid cached list, and corrupt cached bytes must be purged rather than trusted.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Cookie scoping onto a bare public suffix via trailing root dot (`com.`, `co.uk.`, `github.io.`) | `ResolvedDomain` evaluates label counts and suffix identity on `domain.WithoutRootLabel()`, requiring strictly more non-root labels than the matched suffix (`effective.Count() >= 2 && effective.Count() > suffix.Count()`). | `resolved.go` |
| Tenant isolation bypass on overlapping wildcard PSL rules (e.g. `*.run.app` vs `*.mtls.run.app`) or intermediate private trie labels (`nabu.casa`, `r.appspot.com`) | `matchPSLTrie` implements the Mozilla PSL Formal Algorithm: explores both exact and wildcard branches, gives exception rules (`!`) highest priority, chooses the longest explicit rule (`isRule == true`), and never treats intermediate trie nodes as suffixes. | `rules.go` |
| IDNA spoofing, BiDi/CONTEXTJ abuse, cross-script homographs, non-ASCII dot smuggling (`。`, `．`, `｡`), or percent-encoded delimiter smuggling | All non-ASCII and Punycode ACE inputs are normalized strictly with UTS #46 non-transitional IDNA2008 (`StrictDomainName`, `BidiRule`, `CheckJoiners`, `CheckHyphens`, `ValidateLabels`, `VerifyDNSLength`). Percent-decoding permits only non-ASCII UTF-8 sequences (`>= 0x80`), rejecting percent-encoded ASCII bytes and non-STD3 punctuation. Single-label mixed-script homographs are rejected under the UTS #39 Highly Restrictive profile. | `idna.go`, `domain.go` |
| CPU or memory exhaustion from oversized hostnames or validation inputs | `MaxRawInputBytes` (1024), `MaxLabelBytes` (63), `MaxDomainBytes` (253 / 254 absolute), and `MaxLabels` (127) are enforced before and after IDNA normalization, and before parsing in Laravel validation rules. | `idna.go`, `domain.go`, `laraveldomainparser/rule.go` |
| Memory exhaustion or slowloris from remote PSL/IANA list fetches or local files | `RulesFromReader`, `RulesFromFile`, `TopLevelDomainsFromReader`, `TopLevelDomainsFromFile`, `RulesClient`, and `TopLevelDomainsClient` bound reads with `io.LimitReader(r, maxBytes+1)` (default `DefaultMaxListBytes` = 10 MiB, ceiling `MaxAllowedListBytes` = 64 MiB) and enforce finite HTTP timeouts (`DefaultHTTPTimeout` = 15 s). | `rules.go`, `tlds.go`, `storage.go` |
| Downgrade, redirect, or credential-leak attacks on remote list fetches | HTTP clients require `https://` by default (plain `http://` requires explicit opt-in via `WithAllowHTTP(true)` for tests), disable HTTP redirects, enforce entry count caps (`MaxRuleCount`, `MaxTLDCount`), redact URI credentials, query strings, and fragments in errors, and reject HTTP status codes outside 2xx/3xx (`< 200 || >= 400`). | `rules.go`, `tlds.go`, `storage.go` |
| Cache poisoning or availability loss during refresh | Cached payloads are bounded and re-parsed before use; corrupt entries are deleted and refetched. `Refresh` fetches and validates the new payload before overwriting the cache. | `storage.go`, `laraveldomainparser/service.go` |
| Parser panics or invariant drift on untrusted input | Native Go fuzz targets (`FuzzParseAndResolve`, `FuzzParseRules`, `FuzzParseTopLevelDomains`) assert DNS length bounds and `RegistrableDomain.Count() == Suffix.Count()+1` with committed seed corpora. | `fuzz_test.go`, `testdata/fuzz/` |

## Assumptions

- Operators who enable remote refreshes configure trusted HTTPS list URLs (by default the official Mozilla PSL and IANA URLs) and do not pass user-controlled URLs to `RulesClient.Get`, `TopLevelDomainsClient.Get`, or `laraveldomainparser.Config`.
- Applications enforcing cookie scoping or tenant isolation check `Suffix().IsKnown()` (or use `GetICANNDomain` / `GetPrivateDomain` / `GetCookieDomain` directly) and handle errors fail-closed rather than passing unresolved domains to cookie headers.
- The Public Suffix List changes over time; applications that depend on up-to-date private suffixes schedule periodic refreshes via `laraveldomainparser` rather than relying indefinitely on the bundled snapshot.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent `gpt-6.2-astra` security review, all PHP parity conformance tests, the official Mozilla PSL test vectors, the security regression suite, and the Go fuzz targets over their committed corpora.
