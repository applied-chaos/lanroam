package bridge

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeletingTheSavedStateTakesHalfWrittenCopiesToo(t *testing.T) {
	dir := t.TempDir()
	if err := saveDesired(dir, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	for _, left := range []string{cacheFile + ".tmp", "." + cacheFile + ".tmp-123"} {
		if err := os.WriteFile(filepath.Join(dir, left), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := deleteDesired(dir); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
}
