package atomicfile_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
)

// hold writes a file and opens it the way os.Open does on Windows: without delete sharing, so it cannot be replaced.
func hold(t *testing.T) (path string, f *os.File) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return path, f
}

func TestWriteWaitsForAFileHeldBriefly(t *testing.T) {
	path, f := hold(t)
	time.AfterFunc(100*time.Millisecond, func() { _ = f.Close() })
	if err := atomicfile.Write(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Fatalf("got %q", b)
	}
}

func TestWriteGivesUpOnAFileThatStaysHeld(t *testing.T) {
	path, _ := hold(t)
	start := time.Now()
	err := atomicfile.Write(path, []byte("new"), 0o600)
	var le *os.LinkError
	if !errors.As(err, &le) {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Fatalf("got %q", b)
	}
	if ents, _ := os.ReadDir(filepath.Dir(path)); len(ents) != 1 {
		t.Fatalf("leftovers: %v", ents)
	}
}

func TestRemoveWaitsForAFileHeldBriefly(t *testing.T) {
	path, f := hold(t)
	time.AfterFunc(100*time.Millisecond, func() { _ = f.Close() })
	if err := atomicfile.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("still there: %v", err)
	}
}

func TestRemoveGivesUpOnAFileThatStaysHeld(t *testing.T) {
	path, _ := hold(t)
	start := time.Now()
	if err := atomicfile.Remove(path); err == nil {
		t.Fatal("want error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}
