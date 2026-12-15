# Validation

Validate untrusted hostnames in Laravel for Go forms and requests with `laraveldomainparser.ValidDomain`.

## Basic usage

`ValidDomain{}` is ready to use with its zero value. By default it enforces IDNA2008 normalization, rejects trailing root dots, rejects IP literals and bare suffixes, and requires a suffix present in the Public Suffix List (either ICANN or PRIVATE section).

```go
type tenantForm struct {
	Host string `json:"host"`
}

func (f *tenantForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Host, rule.Required, laraveldomainparser.ValidDomain{}),
	)
}
```

Empty string and `nil` values pass validation so optional fields work as expected; combine with `rule.Required` when a hostname is mandatory.

## Validation modes

| Builder method | Behaviour | Example pass | Example fail |
| --- | --- | --- | --- |
| `ValidDomain{}` / `.KnownSuffix()` | Known PSL suffix (ICANN or PRIVATE) and resolvable registrable domain | `example.com`, `app.github.io` | `com`, `github.io`, `example.faketld` |
| `.ICANNOnly()` | Resolvable under an ICANN PSL suffix | `example.com`, `www.pref.okinawa.jp` | `example.faketld`, `co.uk` |
| `.PrivateOnly()` | Resolvable under a PRIVATE PSL suffix | `app.github.io`, `blog.blogspot.com` | `example.com`, `github.io` |
| `.IANAOnly()` | Resolvable under an assigned IANA root-zone TLD | `example.com`, `кто.рф` | `example.faketld`, `localhost` |
| `.AllowUnknownTLD()` | Cookie-domain mode: valid syntax and at least two labels, including unknown TLDs | `example.faketld`, `example.com` | `faketld`, `com`, `192.168.1.1` |

## Additional options

- `.AllowAbsolute()` accepts absolute hostnames with a trailing root dot (`example.com.`). Bare suffixes such as `com.` remain rejected.
- `.WithIDNA2003()` switches hostname normalization from IDNA2008 to legacy IDNA2003 transitional processing.
- `.Message("custom text")` overrides the default message (`"The :attribute field must be a valid domain name."`).
- `.WithRules(rules)` and `.WithTopLevelDomains(tlds)` bind explicit lists for standalone unit tests without booting a Laravel application.

## Failure behaviour

- Inputs longer than `domainparser.MaxRawInputBytes` (1024 bytes) fail immediately before IDNA processing.
- Non-string values, IPv4/IPv6 literals, URI delimiters, control characters, and BiDi/CONTEXTJ violations always fail validation.
- If the configured service cannot load a list (for example when `UseBundledFallback` is `false` and the remote source is down), the rule fails closed.
