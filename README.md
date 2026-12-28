# laravel-go-domain-parser

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-domain-parser/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-domain-parser/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-domain-parser) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-domain-parser/) [![PHP parity: core](https://img.shields.io/badge/parity-core%20%C2%B7%20166%20fixtures-green?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT AND MPL-2.0](https://img.shields.io/badge/licence-MIT%20AND%20MPL--2.0-blue?style=flat)](#status-and-licence) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`jeremykendall/php-domain-parser`](https://github.com/jeremykendall/php-domain-parser): Public Suffix List and IANA root-zone domain parser with IDNA support and Laravel validation.

Resolve untrusted hostnames into registrable domains, subdomains, second-level domains, and ICANN, private, or IANA suffixes using a framework-free Go core package (`domainparser`) plus a Laravel for Go adapter (`laraveldomainparser`).

## Quick start

```shellscript
go get github.com/bowerbird-si/laravel-go-domain-parser
```

```go
package domainparser_test

import (
	"fmt"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	rules, err := domainparser.BundledRules()
	if err != nil {
		panic(err)
	}

	result := rules.Resolve("www.PreF.OkiNawA.jP")
	fmt.Println(result.Domain())
	fmt.Println(result.SubDomain())
	fmt.Println(result.SecondLevelDomain())
	fmt.Println(result.RegistrableDomain())
	fmt.Println(result.Suffix())
	fmt.Println(result.Suffix().IsICANN())
	// Output:
	// www.pref.okinawa.jp
	// www
	// pref
	// pref.okinawa.jp
	// okinawa.jp
	// true
}
```

The same code is in [`example_test.go`](example_test.go); CI compiles and runs it.

## PHP parity

<!-- kit:parity -->
Follows [jeremykendall/php-domain-parser](https://github.com/jeremykendall/php-domain-parser) 6.5.0 (commit `9d0563250b60`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| core | 36 | 32 | 4 | 0 | 166 | 2026-12-15 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-domain-parser/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- **Strict host validation (`domain.strict_validation`):** enforces RFC 1035 wire bounds (253 ASCII bytes, 63 bytes per label, 127 labels, and 1024 raw input bytes), validates Punycode ACE labels on ASCII inputs, rejects percent-encoded ASCII bytes and non-STD3 punctuation, rejects bare absolute suffixes (such as `com.`), and rejects single-label cross-script homographs under the UTS #39 Highly Restrictive profile.
- **Uniform PSL Formal Algorithm (`rules.icann_formal_algorithm`):** applies the Mozilla Public Suffix List Formal Algorithm to both ICANN and private sections, matching only explicit rules, wildcards, and exceptions (longest match wins, exceptions override wildcards).
- **Bounded HTTPS loading (`rules.bounded_loading`):** caps loaded and fetched lists by byte size (`DefaultMaxListBytes` = 10 MiB) and entry count, requires `https://` by default, disables HTTP redirects, hashes cache keys with SHA-256, and redacts URI credentials and query strings in errors.
- **No `__set_state` (`php.set_state`):** PHP's `var_export()` hydration hook is replaced by Go value semantics, `encoding/json` marshaling, and `RulesFromString`/`TopLevelDomainsFromString`.

## Installation and configuration

- Core package: `import domainparser "github.com/bowerbird-si/laravel-go-domain-parser"` (framework-free; depends only on the Go standard library and `golang.org/x/net/idna`).
- Laravel for Go adapter: register `laraveldomainparser.New()` in `laravel.Options.Packages` for `DOMAIN_PARSER_*` configuration, cache-backed list refreshes (`domain-parser:refresh`), and `laraveldomainparser.ValidDomain` validation.

See the [guide](docs/index.md) for configuration, validation rules, cookbook recipes, PHP migration notes, and security guidance.

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-domain-parser` | `go.laravel.com` v0.4.0 | v0.4.0 | v0.4.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
41 tests · 166 PHP fixtures · 3 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-domain-parser`](https://github.com/bowerbird-si/laravel-rust-domain-parser): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

- Based on [`jeremykendall/php-domain-parser`](https://github.com/jeremykendall/php-domain-parser) 6.5.0 (MIT).
- Bundles a snapshot of the [Mozilla Public Suffix List](https://publicsuffix.org/) (MPL-2.0, synced via [`scripts/sync-lists.py`](scripts/sync-lists.py) with checksums in [`data/MANIFEST.json`](data/MANIFEST.json)).
- Bundles a snapshot of the [IANA Root Zone Top-Level Domain List](https://www.iana.org/domains/root/files) (public domain / CC0 factual registry data).
- All third-party notices and licence texts are in [NOTICE](NOTICE) and [LICENSES/](LICENSES/).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: `MIT AND MPL-2.0`. The [MIT licence](LICENSE) covers the code. See [NOTICE](NOTICE) and [LICENSES/](LICENSES/) for bundled data.
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
