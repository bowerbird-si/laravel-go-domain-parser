package laraveldomainparser_test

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

type tenantDomainForm struct {
	Host string `json:"host"`
}

func (f *tenantDomainForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Host, rule.Required, laraveldomainparser.ValidDomain{}.KnownSuffix()),
	)
}

// Example demonstrates installing laraveldomainparser in a Laravel for Go application
// and validating an untrusted tenant hostname with ValidDomain.
func Example() {
	_ = laravel.Options{
		Packages: []laravel.Package{laraveldomainparser.New()},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/tenants/domain", func(r *web.Request) *web.Response {
					form, err := r.Validate[tenantDomainForm]()
					if err != nil {
						return web.Fail(err)
					}
					resolved, err := laraveldomainparser.From(r.Context()).GetCookieDomain(r.Context(), form.Host)
					if err != nil {
						return web.Fail(err)
					}
					return web.Text(fmt.Sprintf("Registrable domain: %s", resolved.RegistrableDomain()))
				})
			},
		},
	}
}
