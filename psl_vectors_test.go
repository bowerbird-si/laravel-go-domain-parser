package domainparser_test

import (
	"bufio"
	"os"
	"regexp"
	"strings"
	"testing"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

var pslVectorLine = regexp.MustCompile(`^checkPublicSuffix\((null|'[^']*'),\s*(null|'[^']*')\);$`)

// TestOfficialPSLVectors executes every vector in Mozilla's official test_psl.txt
// (testdata/test_psl.txt) against the bundled Public Suffix List snapshot.
func TestOfficialPSLVectors(t *testing.T) {
	rules, err := domainparser.BundledRules()
	if err != nil {
		t.Fatalf("BundledRules() failed: %v", err)
	}

	f, err := os.Open("testdata/test_psl.txt")
	if err != nil {
		t.Fatalf("open testdata/test_psl.txt: %v", err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	executed := 0
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		m := pslVectorLine.FindStringSubmatch(line)
		if len(m) != 3 {
			t.Fatalf("testdata/test_psl.txt:%d: unexpected vector syntax %q", lineNo, line)
		}

		inputArg := m[1]
		expectedArg := m[2]

		var res domainparser.ResolvedDomain
		if inputArg == "null" {
			res = rules.ResolveDomain(domainparser.NullDomain())
		} else {
			input := strings.Trim(inputArg, "'")
			res = rules.Resolve(input)
		}

		got, ok := res.RegistrableDomain().Value()
		if expectedArg == "null" {
			if ok {
				t.Errorf("testdata/test_psl.txt:%d: input %s: got registrable %q, want null", lineNo, inputArg, got)
			}
		} else {
			want := strings.Trim(expectedArg, "'")
			if !ok || got != want {
				t.Errorf("testdata/test_psl.txt:%d: input %s: got registrable (%q, %v), want %q", lineNo, inputArg, got, ok, want)
			}
		}
		executed++
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan testdata/test_psl.txt: %v", err)
	}
	if executed < 60 {
		t.Fatalf("executed only %d PSL test vectors, expected >= 60", executed)
	}
}
