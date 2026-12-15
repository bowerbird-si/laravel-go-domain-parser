# Troubleshooting

Diagnose common parsing, resolution, validation, and list-loading failures with `laravel-go-domain-parser`.

## `ErrUnsupportedType` when parsing an IPv4 address

**Symptom:** `DomainFromIDNA2008("192.168.1.2")` or `rules.GetCookieDomain("127.0.0.1")` returns an error matching `ErrUnsupportedType` and `ErrSyntax`.

**Cause:** IPv4 addresses are not domain names and cannot have a public suffix.

**Fix:** Reject IP literals when expecting a hostname, or use `RegisteredNameFromIDNA2008` if you specifically need RFC 3986 registered-name handling without suffix resolution.

## `ErrIdenticalSuffix` or `ErrUnresolvableDomain` on a bare suffix

**Symptom:** `GetCookieDomain("co.uk")`, `GetCookieDomain("com.")`, or `GetPrivateDomain("github.io")` returns `ErrUnableToResolve`, and `Resolve` returns a null registrable domain.

**Cause:** The input equals a public suffix (or has fewer than two non-root labels), so no registrable domain exists beneath it.

**Fix:** Treat this as an invalid cookie or tenant domain. Supply a hostname with at least one label to the left of the suffix (for example `example.co.uk` or `app.github.io`).

## `ErrMissingSuffix` on private or unknown TLDs

**Symptom:** `GetICANNDomain("example.internal")` or `GetPrivateDomain("www.example.com")` returns `ErrMissingSuffix`.

**Cause:** `GetICANNDomain` requires a match in the ICANN PSL section, and `GetPrivateDomain` requires a match in the PRIVATE PSL section.

**Fix:** Use `GetCookieDomain` when you want ICANN + PRIVATE + unknown-TLD cookie-domain resolution, or `ValidDomain{}.AllowUnknownTLD()` in Laravel validation.

## `ErrIDNA` or `ErrSyntax` on Unicode or percent-encoded hosts

**Symptom:** A hostname containing fullwidth digits, disallowed Unicode symbols (`a⒈com`), mixed RTL/LTR scripts, invalid ZWJ/ZWNJ joiners, or encoded delimiters (`%2f`, `%00`) returns `ErrSyntax`.

**Cause:** UTS #46 non-transitional IDNA2008 with STD3, BiDi, and CONTEXTJ checks rejects malformed or spoofing-prone labels.

**Fix:** Strip URI schemes, ports, paths, and whitespace before passing a hostname to the parser. If you must accept legacy IDNA2003 mappings (such as `faß.de` -> `fass.de`), use `DomainFromIDNA2003` or `ValidDomain{}.WithIDNA2003()`.

## `ErrInvalidURI` when fetching from a local test server

**Symptom:** `RulesClient.Get`, `TopLevelDomainsClient.Get`, or `laraveldomainparser` rejects an `http://127.0.0.1:...` URL with `ErrInvalidURI`.

**Cause:** Remote list fetchers require `https://` by default to prevent cleartext transport or redirect downgrades.

**Fix:** Pass `domainparser.WithAllowHTTP(true)` to the client or set `cfg.AllowHTTP = true` programmatically inside tests. Never enable plain HTTP for production list fetches.

## `ErrListTooLarge` when loading a list

**Symptom:** Loading a file or fetching a remote list returns `ErrListTooLarge`.

**Cause:** The payload exceeded `DefaultMaxListBytes` (10 MiB) or the configured `MaxListBytes`.

**Fix:** Verify the URL or file points to a valid PSL or IANA TLD file rather than an HTML error page or archive. If you intentionally load a larger custom list, raise the limit with `WithMaxListBytes` or `DOMAIN_PARSER_MAX_LIST_BYTES` (up to `MaxAllowedListBytes`, 64 MiB).

## A newly delegated suffix is not recognized

**Symptom:** A recently added private hosting suffix resolves under its parent ICANN TLD instead of the new private suffix.

**Cause:** The bundled snapshot reflects the PSL commit recorded in `data/MANIFEST.json`.

**Fix:** Run `domain-parser:refresh` (or call `Service.Refresh(ctx)`) to pull the latest Mozilla Public Suffix List into cache, or update the bundled snapshot with `scripts/sync-lists.py`.
