# Configuration

Configure how `laraveldomainparser` loads, caches, bounds, and refreshes the Mozilla Public Suffix List and the IANA Root Zone Top-Level Domain list.

## Environment variables

`laraveldomainparser.DefaultConfig` reads these variables at application boot. Invalid values fail application startup so misconfigurations are caught early.

| Variable | Config field | Default | Notes |
| --- | --- | --- | --- |
| `DOMAIN_PARSER_PSL_URI` | `PublicSuffixListURI` | `https://publicsuffix.org/list/public_suffix_list.dat` | Must use `https://` |
| `DOMAIN_PARSER_TLD_URI` | `TopLevelDomainListURI` | `https://data.iana.org/TLD/tlds-alpha-by-domain.txt` | Must use `https://` |
| `DOMAIN_PARSER_PSL_PATH` | `PublicSuffixListPath` | `""` | Optional local regular file (no symlinks on Unix); relative paths resolve from `App.BasePath` |
| `DOMAIN_PARSER_TLD_PATH` | `TopLevelDomainListPath` | `""` | Optional local regular file (no symlinks on Unix); relative paths resolve from `App.BasePath` |
| `DOMAIN_PARSER_BUNDLED_FALLBACK` | `UseBundledFallback` | `true` | Falls back to the embedded snapshot on cold start when cache and remote fetch fail (never rolls back a newer in-memory snapshot) |
| `DOMAIN_PARSER_LOCAL_BUNDLED_FALLBACK` | `UseBundledFallbackForLocalPath` | `false` | Opt-in cold-start bundled fallback when a configured local path fails to open or parse |
| `DOMAIN_PARSER_REQUIRE_COMPLETE_PSL` | `RequireCompletePSL` | `true` | Requires non-empty ICANN and PRIVATE sections when loading remote, cached, or local PSL snapshots |
| `DOMAIN_PARSER_CACHE_ENABLED` | `CacheEnabled` | `true` | Stores raw list bytes in Laravel's cache store |
| `DOMAIN_PARSER_CACHE_STORE` | `CacheStore` | `""` | Named Laravel cache store; `""` or `"default"` uses the default store |
| `DOMAIN_PARSER_CACHE_PREFIX` | `CachePrefix` | `"domain_parser:"` | Prefix added before SHA-256 URI keys |
| `DOMAIN_PARSER_CACHE_HMAC_KEY` | `CacheHMACKey` | `""` | Optional HMAC-SHA256 key authenticating cached list payloads against untrusted cache writers |
| `DOMAIN_PARSER_CACHE_TTL` | `CacheTTL` | `24h` | Go duration; must be positive |
| `DOMAIN_PARSER_REFRESH_INTERVAL` | `RefreshInterval` | `0` | In-memory reload interval (`0` keeps the loaded snapshot until `Refresh` or `Forget`; set e.g. `5m` on web workers when running `domain-parser:refresh` out-of-band) |
| `DOMAIN_PARSER_HTTP_TIMEOUT` | `HTTPTimeout` | `15s` | Bounds each remote HTTP fetch; must be positive |
| `DOMAIN_PARSER_MAX_LIST_BYTES` | `MaxListBytes` | `10485760` (10 MiB) | Maximum read or response size; capped at `67108864` (64 MiB) |

## Programmatic overrides

Pass one or more callbacks to `laraveldomainparser.New` to override settings after reading the environment (use `HTTPTransport` when supplying custom TLS or proxy settings so redirect refusal and request timeouts remain enforced):

```go
pkg := laraveldomainparser.New(func(cfg *laraveldomainparser.Config) {
	cfg.CacheTTL = 12 * time.Hour
	cfg.RefreshInterval = 5 * time.Minute
	cfg.UseBundledFallback = true
})
```

## Loading precedence

1. **Local file path (`PublicSuffixListPath` / `TopLevelDomainListPath`):** when set, reads directly from a regular file on disk with `MaxListBytes` enforced and fails closed on open/parse error unless `UseBundledFallbackForLocalPath` is enabled.
2. **In-memory cache:** once loaded, parsed immutable `*domainparser.Rules` and `*domainparser.TopLevelDomains` stay in memory until `RefreshInterval` elapses or `Refresh`/`Forget` is called. When `RefreshInterval` elapses and reloading fails, the last-known-good in-memory snapshot is preserved rather than rolling back to an older bundled copy.
3. **Laravel cache store:** when `CacheEnabled` is true, raw list bytes (optionally wrapped in an HMAC-SHA256 envelope when `CacheHMACKey` is set) are stored under `CachePrefix + "psl:" + sha256(uri)` (or `"tld:"`), preserving case-sensitive URI paths and queries. Corrupt, unauthenticated, or oversized cache entries are ignored and replaced after a validated refetch.
4. **Remote HTTPS fetch:** fetches from the configured URI with `HTTPTimeout`, `MaxListBytes`, strict 2xx status checking, and redirect refusal, validating and parsing the complete payload before writing it to cache.
5. **Bundled fallback:** on cold start (no previously loaded snapshot), when `UseBundledFallback` is true and no local file path is configured, falls back to the embedded snapshot compiled into the binary (`domainparser.BundledRules()` / `domainparser.BundledTopLevelDomains()`).

## Refresh command and multi-worker deployments

Registering `laraveldomainparser.New()` installs the `domain-parser:refresh` console command. Run it on a schedule (for example daily) so private suffixes stay current:

```shellscript
go run ./cmd/artisan domain-parser:refresh
```

Because `domain-parser:refresh` runs in its own Artisan process, configure a shared persistent cache store (such as Redis or database cache, not an in-process memory store) and set a positive `DOMAIN_PARSER_REFRESH_INTERVAL` (for example `5m` or `1h`) on long-lived web and queue workers so they pick up newly cached snapshots automatically. Any HTTP, parse, or cache write failure returns exit code 1 and leaves previously cached valid lists intact.
