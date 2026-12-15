package domainparser_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCoreIsFrameworkFree verifies that the root domainparser package imports no
// go.laravel.com packages and does not depend on golang.org/x/net/publicsuffix.
func TestCoreIsFrameworkFree(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(path, "go.laravel.com") {
				t.Errorf("%s imports framework package %q; core must remain framework-free", e.Name(), path)
			}
			if path == "golang.org/x/net/publicsuffix" {
				t.Errorf("%s imports forbidden package %q", e.Name(), path)
			}
		}
	}
}
