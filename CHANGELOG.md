# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-domain-parser v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-domain-parser@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-domain-parser v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-domain-parser v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-domain-parser@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-domain-parser v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-15

### Added

- Framework-free Go core (`package domainparser`) porting `jeremykendall/php-domain-parser` v6.5.0: `Domain`, `Suffix`, `ResolvedDomain`, `Rules` (ICANN and PRIVATE Mozilla Public Suffix List trie implementing the Formal Algorithm), `TopLevelDomains` (IANA Root Zone TLD list), UTS #46 IDNA2008/IDNA2003 helpers, bounded HTTPS/file/reader/string loaders, cache-backed `RulesStorage` and `TopLevelDomainsStorage` with optional HMAC-SHA256 cache envelopes, and bundled PSL (MPL-2.0) and IANA snapshots.
- Laravel for Go v0.3.0 adapter (`package laraveldomainparser`): `Config` (`DOMAIN_PARSER_*` environment variables), `Package` registration, cache-backed `Service`, `domain-parser:refresh` Artisan command, and `ValidDomain` validation rule.
- Normative PHP 8.4 conformance suite (166 fixtures across 36 shared abilities), official Mozilla PSL test vectors (78 cases), security regression suite, native Go fuzz targets with committed seed corpora, threat model, provenance record, and full documentation site guides.
