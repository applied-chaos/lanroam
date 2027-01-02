package private

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDirIsPrivateRepeatableAndTightensALooseOne(t *testing.T) {
	loose := filepath.Join(t.TempDir(), "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	loosen(t, loose)
	f, err := Create(filepath.Join(loose, "kept"))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := Check(loose); err == nil {
		t.Fatal("the check passes a loose folder")
	}
	for _, dir := range []string{loose, loose, filepath.Join(t.TempDir(), "a", "b")} {
		if err := Dir(dir); err != nil {
			t.Fatal(err)
		}
		if err := Check(dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := Check(filepath.Join(loose, "kept")); err != nil {
		t.Fatalf("existing file: %v", err)
	}
}

func TestCreateIsPrivateInALooseFolderAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	loosen(t, dir)
	p := filepath.Join(dir, "f")
	f, err := Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(p); err != nil {
		t.Fatalf("while still open: %v", err)
	}
	_ = f.Close()
	if _, err := Create(p); !errors.Is(err, os.ErrExist) {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteFileIsReadableByItsUser(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	for _, s := range []string{"first", "2nd"} {
		if err := WriteFile(p, []byte(s)); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(p); err != nil || string(b) != s {
			t.Fatalf("%q %v", b, err)
		}
	}
	if err := CheckOwn(p); err != nil {
		t.Fatal(err)
	}
}

func TestWriteFileTightensALooseFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	loosen(t, p)
	// Whoever opened the loose file must not be able to read what is written next.
	held, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if runtime.GOOS == "windows" {
		_ = held.Close() // an open file cannot be replaced there
	}
	if err := WriteFile(p, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(held); runtime.GOOS != "windows" && (err != nil || string(b) != "old") {
		t.Errorf("an earlier reader sees %q %v", b, err)
	}
	if err := CheckOwn(p); err != nil {
		t.Error(err)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "secret" {
		t.Errorf("%q %v", b, err)
	}
}

func TestWriteFileRefusesWhatIsNotARegularFile(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("kept"), 0o644); err != nil {
		t.Fatal(err)
	}
	paths := []string{dir}
	if err := os.Symlink(target, link); err == nil {
		paths = append(paths, link)
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	for _, p := range paths {
		if err := WriteFile(p, []byte("secret")); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%s: %v", p, err)
		}
	}
	if b, _ := os.ReadFile(target); string(b) != "kept" {
		t.Errorf("target holds %q", b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != len(paths) {
		t.Errorf("leftovers: %v", ents)
	}
}
