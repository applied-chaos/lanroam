package private

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDirIsPrivateRepeatableAndTightensALooseOne(t *testing.T) {
	loose := filepath.Join(t.TempDir(), "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	loosen(t, loose)
	if err := os.WriteFile(filepath.Join(loose, "kept"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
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
