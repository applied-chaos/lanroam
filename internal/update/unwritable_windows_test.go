package update_test

import (
	"os/exec"
	"testing"
)

// makeUnwritable returns the advice the error should give.
func makeUnwritable(t *testing.T, dir string) string {
	t.Helper()
	if out, err := exec.Command("icacls", dir, "/deny", "*S-1-1-0:(WD,AD)").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("icacls", dir, "/remove:d", "*S-1-1-0").Run() })
	return "administrator"
}
