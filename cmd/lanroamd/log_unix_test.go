//go:build !windows

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// launchdLog opens a log as launchd does for StandardErrorPath: write only, here without O_APPEND, the harder case.
func launchdLog(t *testing.T, content string) (string, *os.File) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lanroamd.log")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.Seek(0, 2); err != nil {
		t.Fatal(err)
	}
	return path, f
}

func TestTheServiceLogKeepsItsNewestLinesWithinTheLimit(t *testing.T) {
	path, f := launchdLog(t, "")
	l := boundedLog(f, path, 1000)
	for i := range 500 {
		if _, err := fmt.Fprintf(l, "line %03d\n", i); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Size() > 1000 {
			t.Fatalf("after line %d: %v %v", i, fi.Size(), err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) < 50 || bytes.ContainsRune(b, 0) {
		t.Fatalf("kept %d lines: %q", len(lines), b)
	}
	for i, got := range lines {
		if want := fmt.Sprintf("line %03d", 500-len(lines)+i); got != want {
			t.Fatalf("line %d is %q, want %q", i, got, want)
		}
	}
}

func TestALogThatIsAlreadyTooLongIsCutAtTheFirstLine(t *testing.T) {
	path, f := launchdLog(t, strings.Repeat("old line\n", 10000))
	if _, err := boundedLog(f, path, 1000).Write([]byte("started\n")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if len(b) > 1000 || !bytes.HasPrefix(b, []byte("old line\n")) || !bytes.HasSuffix(b, []byte("old line\nstarted\n")) {
		t.Fatalf("%d bytes: %q", len(b), b)
	}
}

func TestOutputThatIsNotTheServiceLogIsLeftAlone(t *testing.T) {
	_, f := launchdLog(t, strings.Repeat("x", 2000))
	other, _ := launchdLog(t, "")
	for _, path := range []string{other, filepath.Join(t.TempDir(), "missing")} {
		if w := boundedLog(f, path, 1000); w != f {
			t.Errorf("took over a file that is not %s", path)
		}
	}
}
