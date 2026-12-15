//go:build unix

package domainparser_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	domainparser "github.com/bowerbird-si/laravel-go-domain-parser"
)

func TestLocalFileRejectsSymlinksAndFIFOsWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	realPSL := filepath.Join(dir, "real.dat")
	if err := os.WriteFile(realPSL, []byte("// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPSL := filepath.Join(dir, "link.dat")
	if err := os.Symlink(realPSL, linkPSL); err != nil {
		t.Fatal(err)
	}
	if _, err := domainparser.RulesFromFile(linkPSL); !errors.Is(err, domainparser.ErrUnableToLoadResource) {
		t.Fatalf("expected ErrUnableToLoadResource for symlink PSL, got %v", err)
	}
	if _, err := domainparser.TopLevelDomainsFromFile(linkPSL); !errors.Is(err, domainparser.ErrUnableToLoadResource) {
		t.Fatalf("expected ErrUnableToLoadResource for symlink TLD file, got %v", err)
	}

	// Opening a FIFO with no writer must fail immediately without blocking.
	fifoPath := filepath.Join(dir, "psl.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if _, err := domainparser.RulesFromFile(fifoPath); !errors.Is(err, domainparser.ErrUnableToLoadResource) {
		t.Fatalf("expected ErrUnableToLoadResource for FIFO PSL, got %v", err)
	}
	if _, err := domainparser.TopLevelDomainsFromFile(fifoPath); !errors.Is(err, domainparser.ErrUnableToLoadResource) {
		t.Fatalf("expected ErrUnableToLoadResource for FIFO TLD file, got %v", err)
	}
}
