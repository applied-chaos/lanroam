//go:build !windows

package update_test

import (
	"os"
	"testing"
)

// makeUnwritable returns the advice the error should give.
func makeUnwritable(t *testing.T, dir string) string {
	t.Helper()
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	return "sudo"
}
