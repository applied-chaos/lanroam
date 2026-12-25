//go:build !windows

package private

import (
	"os"
	"testing"
)

func loosen(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
}
