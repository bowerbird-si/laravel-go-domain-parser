# Provenance and Clean-Room Boundary

This document records the source provenance and licensing boundaries for `laravel-go-domain-parser`
at commit `v0.1.0`.

## Summary of licences

- **All Go source code (`*.go`, `laraveldomainparser/*.go`)**: MIT License ([`LICENSE`](../LICENSE)).
- **Bundled Mozilla Public Suffix List snapshot (`data/public_suffix_list.dat`)**: MPL-2.0
  ([`LICENSES/MPL-2.0.txt`](../LICENSES/MPL-2.0.txt)).
- **Bundled IANA Root Zone TLD list (`data/tlds-alpha-by-domain.txt`)**: Factual registry data
  published by IANA/PTI (`https://www.iana.org/domains/root/files`,
  `https://www.iana.org/help/licensing-terms`).
- **Official Mozilla PSL test vectors (`testdata/test_psl.txt`)**: CC0-1.0, pinned to commit
  `52389f110536e0a394bb64e93ed532183506f2da` of `publicsuffix/list`.
- **Conformance fixtures (`testdata/conformance/*.json`)**: Normative PHP 8.4 behavioral input/output
  JSON fixtures generated from `jeremykendall/php-domain-parser` v6.5.0 (MIT) by the Rust tandem
  repository (`bowerbird-si/laravel-rust-domain-parser`).

## Upstream MIT-ported components (`jeremykendall/php-domain-parser` v6.5.0)

The API surface, value-object semantics, error taxonomy, IANA TLD list parsing, and storage/client
abstractions follow `jeremykendall/php-domain-parser` v6.5.0 (MIT, commit
`9d0563250b60bced0b38a0d631563bfe2905cfe6`):

| Go file | PHP counterpart (MIT) | Notes |
| --- | --- | --- |
| `domain.go` | `src/Domain.php`, `src/RegisteredName.php` | Label indexing, slicing, prepending/appending, root-label handling, IDNA conversions |
| `suffix.go` | `src/Suffix.php` | Section flags (`ICANN`, `PRIVATE`, `IANA`, `UNKNOWN`) and domain normalization |
| `resolved.go` | `src/ResolvedDomain.php` | Splitting into suffix, registrable domain, SLD, subdomain; mutations re-resolve against originating `*Rules` |
| `tlds.go` | `src/TopLevelDomains.php` | IANA `# Version <N>, Last Updated <date>` header parsing and TLD lookup |
| `idna.go` | `src/Idna.php`, `src/IdnaInfo.php` | UTS #46 conversion backed by `golang.org/x/net/idna`, plus security bounds and script/IPv4 checks |
| `storage.go` | `src/Storage/*` | Bounded HTTP fetchers, cache-backed storage, and storage factory |
| `errors.go` | `src/CannotProcessHost.php`, `src/SyntaxError.php`, `src/UnableToResolveDomain.php`, `src/UnableToLoad*` | Typed Go error structs with sentinel `errors.Is` categories |
| `laraveldomainparser/` | Original Laravel for Go adapter | Not present in upstream PHP |

## Independent PSL trie implementation (`rules.go`)

Upstream `jeremykendall/php-domain-parser` v6.5.0 contains an annotation in `src/Rules.php`
(`Rules::addRule`, lines 100-106) noting Apache-2.0 provenance from `registered-domain-libs` for its
recursive PHP associative-array tree builder.

To avoid any Apache-2.0 code derivation in `laravel-go-domain-parser`:

1. **Zero code copied or translated from `Rules::addRule` or `registered-domain-libs`.** Neither
   `registered-domain-libs` nor upstream `Rules::addRule` was copied, translated, or vendored.
2. **Specification-driven implementation.** `rules.go` implements the Mozilla Public Suffix List
   format and Formal Algorithm directly from the public specification
   (`https://github.com/publicsuffix/list/wiki/Format`):
   - Explicit finite-state section scanning (`// ===BEGIN ICANN DOMAINS===` / `// ===END ICANN DOMAINS===`,
     `// ===BEGIN PRIVATE DOMAINS===` / `// ===END PRIVATE DOMAINS===`) rejecting unclosed or empty sections.
   - Iterative right-to-left typed trie (`trieNode` with `children`, `wildcard`, `exceptions`, and `isRule`).
   - Exact Formal Algorithm evaluation across ICANN and PRIVATE sections: unlisted intermediate nodes
     never match; exception rules (`!`) take precedence over wildcard/exact rules; among remaining
     matches, the rule with the highest label count prevails; implicit `*` fallback applies when no rule
     matches in cookie-domain mode.
3. **Verification.** Behavioral correctness is verified against the official Mozilla PSL test vectors
   (`testdata/test_psl.txt`, 78 cases) and the normative PHP 8.4 conformance fixtures
   (`testdata/conformance/rules.json`), with the deliberate Formal Algorithm divergence documented in
   `parity.toml` (`rules.icann_formal_algorithm`).
