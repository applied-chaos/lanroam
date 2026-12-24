//go:build !windows

package testsock

import (
	"os"
	"path/filepath"
	"testing"
)

// Path returns an address daemon.Listen can use. Not t.TempDir: it holds the test name, which can exceed the
// socket path limit.
func Path(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "lr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}
