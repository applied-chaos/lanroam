//go:build !windows

package private

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loosen(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestCheckRefusesAnotherUsersFile(t *testing.T) {
	path := "/" // root's
	if os.Geteuid() == 0 {
		path = filepath.Join(t.TempDir(), "f")
		if err := WriteFile(path, nil); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, 1, -1); err != nil {
			t.Fatal(err)
		}
	}
	if err := Check(path); err == nil || !strings.Contains(err.Error(), "does not belong to uid") {
		t.Fatalf("err = %v", err)
	}
}
