# Security

Understand the trust boundaries, hostname normalization rules, and list fetch bounds that protect cookie scoping and tenant isolation.

## Trust boundaries

Hostnames submitted in HTTP headers, form fields, redirect URLs, or tenant settings are untrusted input. `laravel-go-domain-parser` treats every parsed hostname and every loaded or fetched PSL/IANA payload as untrusted. See [the threat model](../design/threat-model.md) for the full threat table and verification checklist.

## What the package enforces

- **Strict DNS length bounds:** `MaxRawInputBytes` (1024), `MaxLabelBytes` (63), `MaxDomainBytes` (253, or 254 with a trailing root dot), and `MaxLabels` (127) are enforced before and after IDNA normalization.
- **Strict IDNA2008 and homograph checks:** non-ASCII and Punycode ACE inputs are processed through UTS #46 non-transitional IDNA2008 with STD3 ASCII rules, BiDi validation, CONTEXTJ joiner checks, hyphen validation, and DNS length verification. Percent-encoding permits only non-ASCII UTF-8 bytes, non-ASCII dot equivalents (`。`, `．`, `｡`) canonicalize to ASCII `.`, and single-label mixed-script homographs are rejected under the UTS #39 Highly Restrictive profile.
- **No cookie scoping onto bare suffixes:** bare public suffixes with or without trailing root dots (`com`, `com.`, `co.uk.`, `github.io.`) never resolve to a registrable domain.
- **Longest-match PSL Formal Algorithm:** overlapping wildcard rules (such as `*.run.app` and `*.mtls.run.app`) always select the most specific matching rule, and intermediate private trie nodes (`nabu.casa`, `r.appspot.com`) are never misclassified as private suffixes.
- **Bounded list loading and HTTPS-only fetches:** readers, local files, and HTTP fetches cap payloads at `DefaultMaxListBytes` (10 MiB, ceiling `MaxAllowedListBytes` = 64 MiB) and cap rule/TLD counts (`MaxRuleCount`, `MaxTLDCount`). HTTP clients require `https://` by default, disable HTTP redirects, redact URI credentials and query strings from errors, and enforce `DefaultHTTPTimeout` (15 s).
- **Atomic cache updates:** `Refresh` fetches and parses a new list before writing to the cache or swapping in-memory state; corrupt cached bytes are purged and refetched.

## What your application must still do

- **Check errors and suffix status fail-closed:** when deriving a cookie `Domain` attribute or tenant key, call `GetCookieDomain` (or `GetICANNDomain`) and reject errors instead of falling back to the raw hostname. Check `resolved.Suffix().IsKnown()` if you do not want cookies scoped on unlisted TLDs.
- **Keep list URLs trusted:** never pass user-controlled URLs to `RulesClient.Get`, `TopLevelDomainsClient.Get`, or `laraveldomainparser.Config`.
- **Keep snapshots current:** schedule `domain-parser:refresh` (or periodic `Service.Refresh`) so newly added private suffixes (hosting platforms and SaaS subdomains) are enforced promptly.
- **Report vulnerabilities privately:** see [SECURITY.md](../SECURITY.md) for private vulnerability reporting and supported versions.
