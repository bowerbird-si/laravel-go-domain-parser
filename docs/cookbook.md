# Cookbook

End-to-end recipes for cookie scoping, multi-tenant hostname validation, scheduled list refreshes, and standalone IDNA domain parsing.

## Scope session cookies safely

**Goal:** derive a safe cookie `Domain` value from an incoming request host without ever setting cookies on a bare public suffix or shared hosting platform suffix.

**Setup:** import `github.com/bowerbird-si/laravel-go-domain-parser`.

```go
package cookiescope

import (
	"errors"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

var ErrUnsafeCookieHost = errors.New("host cannot carry a scoped cookie")

// CookieDomain returns the ASCII registrable domain for host when it resolves
// under a known Public Suffix List entry (ICANN or PRIVATE).
func CookieDomain(rules *domainparser.Rules, host string) (string, error) {
	resolved, err := rules.GetCookieDomain(host)
	if err != nil {
		return "", ErrUnsafeCookieHost
	}
	if !resolved.Suffix().IsKnown() {
		return "", ErrUnsafeCookieHost
	}
	ascii, err := resolved.RegistrableDomain().ToASCII()
	if err != nil || ascii.IsNull() {
		return "", ErrUnsafeCookieHost
	}
	return ascii.String(), nil
}
```

**How it works and pitfalls:** `GetCookieDomain` considers both ICANN and PRIVATE sections of the Public Suffix List. For `shop.example.co.uk` it returns `example.co.uk`; for `tenant.github.io` it returns `tenant.github.io` (preventing cross-tenant cookie leaks across `github.io`); for `co.uk`, `github.io`, `com.`, or an IPv4 address it returns `ErrUnsafeCookieHost`. Always convert the returned registrable domain with `ToASCII()` before writing an HTTP `Set-Cookie` header.

## Validate custom tenant hostnames in Laravel for Go

**Goal:** accept custom domains in a Laravel for Go endpoint only when they have a known public suffix and a valid registrable domain, then extract the registrable domain for tenant lookup.

**Setup:** install `laraveldomainparser.New()` in `laravel.Options.Packages`.

```go
package tenants

import (
	"fmt"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/bowerbird-si/laravel-go-domain-parser/laraveldomainparser"
)

type customDomainRequest struct {
	Host string `json:"host"`
}

func (f *customDomainRequest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Host, rule.Required, laraveldomainparser.ValidDomain{}.KnownSuffix()),
	)
}

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{laraveldomainparser.New()},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/tenants/domains", func(r *web.Request) *web.Response {
					form, err := r.Validate[customDomainRequest]()
					if err != nil {
						return web.Fail(err)
					}
					resolved, err := laraveldomainparser.From(r.Context()).GetCookieDomain(r.Context(), form.Host)
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(fmt.Sprintf("Registered %s (suffix %s)", resolved.RegistrableDomain(), resolved.Suffix()))
				})
			},
		},
	}
}
```

**How it works and pitfalls:** `ValidDomain{}.KnownSuffix()` rejects bare suffixes, unknown TLDs, trailing root dots, IP addresses, and inputs over `MaxRawInputBytes`. Because the route handler resolves the host through `laraveldomainparser.From(r.Context())`, validation and handler share the same cached Public Suffix List instance.

## Refresh cached lists on demand or on a schedule

**Goal:** keep the Public Suffix List and IANA TLD list fresh in a shared Laravel cache store without making HTTP requests on every incoming web request.

**Setup:** configure `DOMAIN_PARSER_CACHE_TTL=24h` and `DOMAIN_PARSER_REFRESH_INTERVAL=1h` (or run `domain-parser:refresh` from cron/scheduler).

```go
package refreshjob

import (
	"context"
	"time"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-domain-parser/laraveldomainparser"
)

func Package() laravel.Package {
	return laraveldomainparser.New(func(cfg *laraveldomainparser.Config) {
		cfg.CacheEnabled = true
		cfg.CacheTTL = 24 * time.Hour
		cfg.RefreshInterval = time.Hour
		cfg.UseBundledFallback = true
	})
}

func RefreshAll(ctx context.Context) error {
	return laraveldomainparser.From(ctx).Refresh(ctx)
}
```

**How it works and pitfalls:** `Refresh` downloads and parses the new lists completely before writing them to the cache or replacing the in-memory pointers. If the remote endpoint returns a 5xx response, times out, or exceeds `MaxListBytes`, the previous valid snapshot stays active and `Refresh` returns the error for monitoring.

## Parse IDNA hostnames and check IANA root-zone TLDs without Laravel

**Goal:** normalize internationalized hostnames, inspect labels right-to-left, and verify the TLD against the IANA Root Zone list in a standalone Go service or CLI.

**Setup:** import only `github.com/bowerbird-si/laravel-go-domain-parser`.

```go
package inspect

import (
	"fmt"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

func InspectIDN(raw string) (string, string, error) {
	domain, err := domainparser.DomainFromIDNA2008(raw)
	if err != nil {
		return "", "", err
	}
	ascii, err := domain.ToASCII()
	if err != nil {
		return "", "", err
	}
	tlds, err := domainparser.BundledTopLevelDomains()
	if err != nil {
		return "", "", err
	}
	resolved, err := tlds.GetIANADomainFor(domain)
	if err != nil {
		return "", "", err
	}
	return ascii.String(), fmt.Sprintf("%s (IANA=%v)", resolved.Suffix(), resolved.Suffix().IsIANA()), nil
}
```

**How it works and pitfalls:** `DomainFromIDNA2008` preserves Unicode display form (`faß.de` stays `faß.de`) while enforcing strict UTS #46 non-transitional rules. Calling `ToASCII()` produces `xn--fa-hia.de` for DNS or wire protocols, and `tlds.GetIANADomainFor(domain)` verifies the TLD directly against the IANA Root Zone list without needing network access.
