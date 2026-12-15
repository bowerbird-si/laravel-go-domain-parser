# Getting started

Install `laravel-go-domain-parser`, resolve a hostname with the framework-free core package, and register the Laravel for Go adapter in your application.

## Prerequisites

- Go 1.27 or newer.
- Optional: Laravel for Go `v0.3.0` if you use the `laraveldomainparser` adapter.

## Install

```shellscript
go get github.com/bowerbird-si/laravel-go-domain-parser
```

The root package `domainparser` depends only on the Go standard library and `golang.org/x/net/idna`. It does not import `go.laravel.com`.

## Parse a domain with the core package

Use `BundledRules()` to load the embedded Mozilla Public Suffix List snapshot, or load a custom file with `RulesFromFile` or `RulesFromString`:

```go
package main

import (
	"fmt"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

func main() {
	rules, err := domainparser.BundledRules()
	if err != nil {
		panic(err)
	}

	result := rules.Resolve("www.PreF.OkiNawA.jP")
	fmt.Println(result.Domain())            // www.pref.okinawa.jp
	fmt.Println(result.SubDomain())         // www
	fmt.Println(result.SecondLevelDomain()) // pref
	fmt.Println(result.RegistrableDomain()) // pref.okinawa.jp
	fmt.Println(result.Suffix())            // okinawa.jp
	fmt.Println(result.Suffix().IsICANN())  // true
}
```

For strict resolution that returns an error when a host is invalid or has no registrable domain, call `GetCookieDomain`, `GetICANNDomain`, or `GetPrivateDomain`:

```go
resolved, err := rules.GetICANNDomain("private.ulb.ac.be")
if err != nil {
	// Matches ErrSyntax or ErrUnableToResolve (and ErrCannotProcessHost).
	panic(err)
}
fmt.Println(resolved.RegistrableDomain()) // ulb.ac.be
```

To resolve against the IANA Root Zone Top-Level Domain list instead of the Public Suffix List, use `BundledTopLevelDomains()` or `TopLevelDomainsFromFile`:

```go
tlds, err := domainparser.BundledTopLevelDomains()
if err != nil {
	panic(err)
}
iana, err := tlds.GetIANADomain("www.pref.okinawa.jp")
if err != nil {
	panic(err)
}
fmt.Println(iana.Suffix())          // jp
fmt.Println(iana.Suffix().IsIANA()) // true
```

## Register the Laravel for Go adapter

Install `laraveldomainparser.New()` in `laravel.Options.Packages` to register the cache-backed refresher service, the `domain-parser:refresh` console command, and the `ValidDomain` validation rule:

```go
package main

import (
	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-domain-parser/laraveldomainparser"
)

func options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			laraveldomainparser.New(),
		},
	}
}
```

## Next

- Configure caching, refresh intervals, and local list files in [Configuration](configuration.md).
- Validate untrusted hostnames in requests with [Validation](validation.md).
- Explore full application examples in [Cookbook](cookbook.md).
