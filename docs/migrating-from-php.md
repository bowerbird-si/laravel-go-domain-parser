# Migrating from PHP

Map `jeremykendall/php-domain-parser` 6.5.0 classes, methods, exceptions, and storage factories to `laravel-go-domain-parser`, and review deliberate differences.

## Side-by-side example

PHP (`jeremykendall/php-domain-parser`):

```php
use Pdp\Domain;
use Pdp\Rules;

$rules = Rules::fromPath('/path/to/public_suffix_list.dat');
$domain = Domain::fromIDNA2008('www.PreF.OkiNawA.jP');
$result = $rules->resolve($domain);

$result->registrableDomain()->toString(); // 'pref.okinawa.jp'
$result->suffix()->toString();            // 'okinawa.jp'
$result->suffix()->isICANN();             // true
```

Go (`laravel-go-domain-parser`):

```go
rules, err := domainparser.RulesFromFile("/path/to/public_suffix_list.dat")
if err != nil {
	return err
}
domain, err := domainparser.DomainFromIDNA2008("www.PreF.OkiNawA.jP")
if err != nil {
	return err
}
result := rules.ResolveDomain(domain)

result.RegistrableDomain().String() // "pref.okinawa.jp"
result.Suffix().String()            // "okinawa.jp"
result.Suffix().IsICANN()           // true
```

## API mapping

| PHP (`Pdp\*`) | Go (`domainparser`) |
| --- | --- |
| `Domain::fromIDNA2008($host)` | `DomainFromIDNA2008(host)` / `ParseDomain(host)` |
| `Domain::fromIDNA2003($host)` | `DomainFromIDNA2003(host)` |
| `Domain::fromIDNA2008(null)` | `NullDomain()` |
| `RegisteredName::fromIDNA2008($host)` | `RegisteredNameFromIDNA2008(host)` |
| `RegisteredName::fromIDNA2003($host)` | `RegisteredNameFromIDNA2003(host)` |
| `$domain->value()` / `toString()` | `d.Value()` / `d.String()` |
| `$domain->labels()` / `label($k)` / `keys($l)` | `d.Labels()` / `d.Label(k)` / `d.Keys(filter)` |
| `$domain->toAscii()` / `toUnicode()` | `d.ToASCII()` / `d.ToUnicode()` |
| `$domain->withLabel` / `withoutLabel` / `prepend` / `append` / `slice` / `clear` | `d.WithLabel` / `WithoutLabel` / `Prepend` / `Append` / `Slice` / `Clear` |
| `$domain->withRootLabel()` / `withoutRootLabel()` / `isAbsolute()` | `d.WithRootLabel()` / `WithoutRootLabel()` / `IsAbsolute()` |
| `Suffix::fromICANN` / `fromPrivate` / `fromIANA` / `fromUnknown` | `SuffixFromICANN` / `SuffixFromPrivate` / `SuffixFromIANA` / `SuffixFromUnknown` |
| `$suffix->isKnown()` / `isPublicSuffix()` / `isICANN()` / `isPrivate()` / `isIANA()` | `s.IsKnown()` / `IsPublicSuffix()` / `IsICANN()` / `IsPrivate()` / `IsIANA()` |
| `ResolvedDomain::fromICANN` / `fromPrivate` / `fromIANA` / `fromUnknown` | `ResolvedDomainFromICANN` / `ResolvedDomainFromPrivate` / `ResolvedDomainFromIANA` / `ResolvedDomainFromUnknown` |
| `$resolved->withSubDomain` / `withSecondLevelDomain` / `withSuffix` | `r.WithSubDomain` / `WithoutSubDomain` / `WithSecondLevelDomain` / `WithSuffix` |
| `Rules::fromString` / `fromPath` | `RulesFromString` / `RulesFromFile` / `RulesFromReader` / `BundledRules` |
| `$rules->resolve` / `getCookieDomain` / `getICANNDomain` / `getPrivateDomain` | `r.Resolve` / `GetCookieDomain` / `GetICANNDomain` / `GetPrivateDomain` |
| `TopLevelDomains::fromString` / `fromPath` | `TopLevelDomainsFromString` / `TopLevelDomainsFromFile` / `TopLevelDomainsFromReader` / `BundledTopLevelDomains` |
| `$tlds->version()` / `lastUpdated()` / `count()` / `isEmpty()` | `t.Version()` / `LastUpdated()` / `Count()` / `IsEmpty()` |
| `$tlds->resolve` / `getIANADomain` | `t.Resolve` / `GetIANADomain` |
| `Storage\PsrStorageFactory` / `RulesStorage` / `TopLevelDomainsStorage` | `NewStorageFactory` / `RulesStorage` / `TopLevelDomainsStorage` |
| `ResourceUri::PUBLIC_SUFFIX_LIST_URI` / `TOP_LEVEL_DOMAIN_LIST_URI` | `PublicSuffixListURI` / `TopLevelDomainListURI` |
| `CannotProcessHost` | `errors.Is(err, ErrCannotProcessHost)` |
| `SyntaxError` | `errors.Is(err, ErrSyntax)` (and `*SyntaxError`) |
| `UnableToResolveDomain` | `errors.Is(err, ErrUnableToResolve)` (and `*ResolveError`) |
| `UnableToLoadResource` | `errors.Is(err, ErrUnableToLoadResource)` (and `*LoadError`) |
| `UnableToLoadPublicSuffixList` | `errors.Is(err, ErrUnableToLoadPublicSuffixList)` |
| `UnableToLoadTopLevelDomainList` | `errors.Is(err, ErrUnableToLoadTopLevelDomainList)` |

## Deliberate differences from PHP

- **Strict host validation (`domain.strict_validation`):** ASCII hostnames enforce RFC 1035/STD3 LDH syntax (rejecting `_` and `--` in positions 3-4 except valid `xn--` ACE labels), DNS wire bounds (253 ASCII bytes / 254 with trailing root dot, 63 bytes per label, 127 labels), and `MaxRawInputBytes` (1024 bytes) before resolution. Punycode ACE labels are validated on ASCII inputs, percent-encoded ASCII bytes are rejected, canonical and WHATWG browser IPv4 forms (`127.1`, `0177.0.0.1`, `0x7f.0.0.1`, `2130706433`, numeric final labels) are rejected unconditionally at both parser and resolver boundaries, bare absolute suffixes (such as `com.`) are rejected, and single-label cross-script homographs (such as Latin + Cyrillic or Latin + Greek) are rejected. Mutating a `ResolvedDomain` returned by `*Rules` (`WithSubDomain`, `WithSecondLevelDomain`, `WithSuffix`) re-resolves against that `*Rules` so stale suffix metadata cannot survive mutation.
- **Uniform PSL Formal Algorithm (`rules.icann_formal_algorithm`):** `resolveSuffix` and `matchPSLTrie` apply the Mozilla PSL Formal Algorithm uniformly across both ICANN and private sections, rejecting wildcards outside the leftmost label, prioritizing exception rules (`!`) across sections, and matching only explicit rules (so `tenant.app.mtls.run.app` matches `*.mtls.run.app` rather than stopping at `*.run.app`, and unlisted intermediate ICANN labels are not treated as suffixes).
- **Bounded HTTPS loading, complete snapshots, and SHA-256 cache keys (`rules.bounded_loading`):** string constructors, readers, local files (regular files only, non-blocking `O_NOFOLLOW` on Unix), and HTTP clients enforce `DefaultMaxListBytes` (10 MiB) and raw entry-count caps (`MaxRuleCount`, `MaxTLDCount`), reject empty/truncated/unclosed PSL and empty IANA payloads, require `https://` by default (use `WithAllowHTTP(true)` in tests), reject non-2xx responses and HTTP redirects, redact URI credentials and query strings across startup and wrapped transport errors, preserve case-sensitive URI paths and queries in SHA-256 cache keys, and support optional HMAC-SHA256 cache authentication (`WithCacheHMACKey`).
- **Typed `IDNAMode` instead of raw PHP/ICU option bitmasks:** Go exposes `IDNA2008` (non-transitional UTS #46 with STD3, BiDi, and CONTEXTJ) and `IDNA2003` (transitional UTS #46) rather than raw PHP `IDNA_*` bitmasks, and omits PHP `@internal` stream/TTL helper classes (`Stream`, `TimeToLive`, `IdnaInfo::fromIntl`).
- **No `__set_state` (`php.set_state`):** Go uses comparable value types, `encoding/json` marshaling, and `RulesFromString`/`TopLevelDomainsFromString` in place of PHP's `var_export()` hydration hook.
- **Bundled snapshot included:** `BundledRules()` and `BundledTopLevelDomains()` provide ready-to-use embedded snapshots for offline or cold-start fallback operation without external file setup.
