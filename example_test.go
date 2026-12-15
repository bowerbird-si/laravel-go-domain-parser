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
