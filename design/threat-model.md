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
| Cookie scoping onto a bare public suffix via trailing root dot (`com.`, `co.uk.`, `github.io.`) or hostname mutation (`example.io` -> `WithSecondLevelDomain("github")`) | `ResolvedDomain` evaluates label counts and suffix identity on `domain.WithoutRootLabel()`, requiring strictly more non-root labels than the matched suffix (`effective.Count() >= 2 && effective.Count() > suffix.Count()`). Mutations on a `*Rules`-resolved domain (`WithSubDomain`, `WithoutSubDomain`, `WithSecondLevelDomain`, `WithSuffix`) re-resolve the mutated hostname against the originating `*Rules`. | `resolved.go`, `rules.go` |
| Tenant isolation bypass on overlapping wildcard PSL rules (`*.run.app` vs `*.mtls.run.app`), cross-section exceptions, or intermediate trie labels (`nabu.casa`, `r.appspot.com`) | `matchPSLTrie` and `resolveSuffix` implement the Mozilla PSL Formal Algorithm across both ICANN and PRIVATE sections: evaluate both tries before fallback, reject wildcards outside the leftmost label, give exception rules (`!`) highest priority across sections, choose the longest explicit rule (`isRule == true`), and never treat unlisted intermediate nodes as suffixes. | `rules.go` |
| IDNA spoofing, BiDi/CONTEXTJ abuse, single-label cross-script homographs, non-STD3 ASCII (`_`, `--` at pos 3-4), WHATWG IPv4 shorthand (`127.1`, `0177.0.0.1`, `0x7f.0.0.1`, `2130706433`), non-ASCII dot smuggling (`。`, `．`, `｡`), or percent-encoded delimiter smuggling | All non-ASCII and Punycode ACE inputs are normalized strictly with UTS #46 non-transitional IDNA2008 (`StrictDomainName`, `BidiRule`, `CheckJoiners`, `CheckHyphens`, `ValidateLabels`, `VerifyDNSLength`). ASCII labels enforce RFC 1035/STD3 LDH syntax. Percent-decoding permits only non-ASCII UTF-8 sequences (`>= 0x80`). Single-label cross-script combinations outside single-script and Latin + CJK profiles are rejected (full UTS #39 confusables and RFC 5892 CONTEXTO punctuation checks are out of scope). Canonical and WHATWG browser IPv4 forms are rejected unconditionally at both parser and resolver boundaries. | `idna.go`, `domain.go`, `rules.go`, `tlds.go` |
| CPU or memory exhaustion from oversized hostnames, validation inputs, or error retention | `MaxRawInputBytes` (1024), `MaxLabelBytes` (63), `MaxDomainBytes` (253 / 254 absolute), and `MaxLabels` (127) are enforced before allocation in `DomainFrom*`, `IDNAToASCII`, `IDNAToUnicode`, and `ValidDomain`; error structs truncate oversized host values to constant size. | `idna.go`, `domain.go`, `errors.go`, `laraveldomainparser/rule.go` |
| Memory exhaustion, FIFO blocking, symlink traversal, or slowloris from remote list fetches, string constructors, or local files | String constructors, readers, local files, and HTTP fetches bound sizes (`DefaultMaxListBytes` = 10 MiB, ceiling `MaxAllowedListBytes` = 64 MiB) and count raw entries before deduplication (`MaxRuleCount`, `MaxTLDCount`). Unix local file opens use `O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW` and verify `IsRegular()`. `Rules` and `TopLevelDomains` refresh locks are separate. | `rules.go`, `tlds.go`, `storage.go`, `openfile_unix.go`, `laraveldomainparser/service.go` |
| Downgrade, redirect, credential-leak, or truncation attacks on remote list fetches | HTTP clients require `https://` by default (`WithAllowHTTP(true)` is programmatic-only), reject non-2xx responses (`< 200 || >= 300`), enforce redirect refusal and per-request context timeouts even on supplied `*http.Client` instances (and provide `WithHTTPTransport`), redact URI credentials and query strings in startup config errors and wrapped `*url.Error` causes, and reject empty, unclosed, or missing-PRIVATE PSL responses and empty IANA lists. | `rules.go`, `tlds.go`, `storage.go`, `laraveldomainparser/config.go` |
| Cache poisoning, key collision, silent rollback, or availability loss during refresh | Cache keys lowercase only scheme and host while preserving case-sensitive path and query components. Concurrent cache misses coalesce per storage instance and reclaim idle lock entries. Optional timestamped HMAC-SHA256 cache envelopes (`WithCacheHMACKey` / `DOMAIN_PARSER_CACHE_HMAC_KEY`) bind cached payloads to cache key and timestamp, rejecting tampered payloads and entries older than the configured cache TTL. Failed reloads preserve the last-known-good in-memory snapshot instead of rolling back to the bundled copy, explicit local file paths fail closed unless opted in, and `Refresh` surfaces cache write failures. | `storage.go`, `laraveldomainparser/service.go`, `laraveldomainparser/config.go` |
| Parser panics or invariant drift on untrusted input | Native Go fuzz targets (`FuzzParseAndResolve`, `FuzzParseRules`, `FuzzParseTopLevelDomains`) assert DNS length bounds and `RegistrableDomain.Count() == Suffix.Count()+1` with committed seed corpora. | `fuzz_test.go`, `testdata/fuzz/` |

## Assumptions

- Operators who enable remote refreshes configure trusted HTTPS list URLs (by default the official Mozilla PSL and IANA URLs) and do not pass user-controlled URLs to `RulesClient.Get`, `TopLevelDomainsClient.Get`, or `laraveldomainparser.Config`.
- Applications enforcing cookie scoping or tenant isolation use the combined ICANN + PRIVATE lookup (`GetCookieDomain`) and check `Suffix().IsKnown()` fail-closed rather than passing unresolved domains to cookie headers or using `GetICANNDomain` alone (which treats PRIVATE-section hosting domains such as `github.io` as registrable domains under `io`). For CORS single-origin authorization, applications compare the normalized scheme, host, and port.
- Operators restrict cache write access to trusted application and refresh publishers. `DOMAIN_PARSER_CACHE_HMAC_KEY` (`WithCacheHMACKey`) adds defense-in-depth against unauthorized tampering and bounds stale replay to the cache TTL, but does not prevent replay of an older authentic snapshot within the TTL window if an untrusted writer can overwrite cache keys.
- The Public Suffix List changes over time; applications that depend on up-to-date private suffixes schedule periodic refreshes via `domain-parser:refresh` against a persistent cache store and set a positive `DOMAIN_PARSER_REFRESH_INTERVAL` on long-lived workers.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent `gpt-6.2-astra` security review, all PHP parity conformance tests, the official Mozilla PSL test vectors, the security regression suite, and the Go fuzz targets over their committed corpora.
