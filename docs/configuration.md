# Configuration

Configure how `laraveldomainparser` loads, caches, bounds, and refreshes the Mozilla Public Suffix List and the IANA Root Zone Top-Level Domain list.

## Environment variables

`laraveldomainparser.DefaultConfig` reads these variables at application boot. Invalid values fail application startup so misconfigurations are caught early.

| Variable | Config field | Default | Notes |
| --- | --- | --- | --- |
| `DOMAIN_PARSER_PSL_URI` | `PublicSuffixListURI` | `https://publicsuffix.org/list/public_suffix_list.dat` | Must use `https://` |
| `DOMAIN_PARSER_TLD_URI` | `TopLevelDomainListURI` | `https://data.iana.org/TLD/tlds-alpha-by-domain.txt` | Must use `https://` |
| `DOMAIN_PARSER_PSL_PATH` | `PublicSuffixListPath` | `""` | Optional local file; relative paths resolve from `App.BasePath` |
| `DOMAIN_PARSER_TLD_PATH` | `TopLevelDomainListPath` | `""` | Optional local file; relative paths resolve from `App.BasePath` |
| `DOMAIN_PARSER_BUNDLED_FALLBACK` | `UseBundledFallback` | `true` | Falls back to the embedded snapshot when cache and remote fetch fail |
| `DOMAIN_PARSER_CACHE_ENABLED` | `CacheEnabled` | `true` | Stores raw list bytes in Laravel's cache store |
| `DOMAIN_PARSER_CACHE_STORE` | `CacheStore` | `""` | Named Laravel cache store; `""` or `"default"` uses the default store |
| `DOMAIN_PARSER_CACHE_PREFIX` | `CachePrefix` | `"domain_parser:"` | Prefix added before SHA-256 URI keys |
| `DOMAIN_PARSER_CACHE_TTL` | `CacheTTL` | `24h` | Go duration; must be positive |
| `DOMAIN_PARSER_REFRESH_INTERVAL` | `RefreshInterval` | `0` | In-memory reload interval (`0` keeps the loaded snapshot until `Refresh` or `Forget`) |
| `DOMAIN_PARSER_HTTP_TIMEOUT` | `HTTPTimeout` | `15s` | Bounds each remote HTTP fetch; must be positive |
| `DOMAIN_PARSER_MAX_LIST_BYTES` | `MaxListBytes` | `10485760` (10 MiB) | Maximum read or response size; capped at `67108864` (64 MiB) |

## Programmatic overrides

Pass one or more callbacks to `laraveldomainparser.New` to override settings after reading the environment:

```go
pkg := laraveldomainparser.New(func(cfg *laraveldomainparser.Config) {
	cfg.CacheTTL = 12 * time.Hour
	cfg.RefreshInterval = time.Hour
	cfg.UseBundledFallback = true
})
```

## Loading precedence

1. **Local file path (`PublicSuffixListPath` / `TopLevelDomainListPath`):** when set, reads directly from disk with `MaxListBytes` enforced.
2. **In-memory cache:** once loaded, parsed immutable `*domainparser.Rules` and `*domainparser.TopLevelDomains` stay in memory until `RefreshInterval` elapses or `Refresh`/`Forget` is called.
3. **Laravel cache store:** when `CacheEnabled` is true, raw list bytes are stored under `CachePrefix + "psl:" + sha256(uri)` (or `"tld:"`). Corrupt or oversized cache entries are deleted automatically and refetched.
4. **Remote HTTPS fetch:** fetches from the configured URI with `HTTPTimeout` and `MaxListBytes`, validating and parsing the payload before writing it to cache.
5. **Bundled fallback:** when `UseBundledFallback` is true and remote/cache loading fails, falls back to the embedded snapshot compiled into the binary (`domainparser.BundledRules()` / `domainparser.BundledTopLevelDomains()`).

## Refresh command

Registering `laraveldomainparser.New()` installs the `domain-parser:refresh` console command. Run it on a schedule (for example daily) so private suffixes stay current:

```shellscript
go run ./cmd/artisan domain-parser:refresh
```

A failed refresh returns exit code 1 and leaves any previously cached valid list intact.
