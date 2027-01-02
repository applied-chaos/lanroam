package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/applied-chaos/lanroam/internal/private"
)

func TestStateDirDefaultsToApplicationSupport(t *testing.T) {
	t.Setenv("LANROAM_STATE_DIR", "")
	got, err := stateDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != "/Library/Application Support/LANRoam" {
		t.Fatalf("got %q, want %q", got, "/Library/Application Support/LANRoam")
	}

	custom := filepath.Join(t.TempDir(), "custom")
	t.Setenv("LANROAM_STATE_DIR", custom)
	got, err = stateDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != custom {
		t.Fatalf("got %q, want %q", got, custom)
	}

	oldDir := filepath.Join(t.TempDir(), "legacy")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err = resolveStateDir(custom, oldDir, filepath.Join(t.TempDir(), "new"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if got != custom {
		t.Fatalf("got %q, want %q", got, custom)
	}
	if _, err := os.Stat(oldDir); err != nil {
		t.Fatalf("override should not touch legacy dir: %v", err)
	}
}

func TestResolveStateDirMigratesOnlyAsRoot(t *testing.T) {
	oldDir := filepath.Join(t.TempDir(), "legacy")
	newDir := filepath.Join(t.TempDir(), "new")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "machine-id"), []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := resolveStateDir("", oldDir, newDir, 501)
	if err != nil {
		t.Fatal(err)
	}
	if got != newDir {
		t.Fatalf("got %q, want %q", got, newDir)
	}
	if _, err := os.Stat(filepath.Join(newDir, "machine-id")); !os.IsNotExist(err) {
		t.Fatalf("non-root should not migrate legacy state: %v", err)
	}
}

func TestMigrateStateDirMovesLegacyStateAndIsIdempotent(t *testing.T) {
	base := t.TempDir()
	oldDir := filepath.Join(base, "var-lib-lanroam")
	newDir := filepath.Join(base, "Application Support", "LANRoam")

	files := map[string]string{
		"machine-id":        "0123456789abcdef\n",
		"last-network":      "net_12345678\n",
		"server":            "https://admin.example.test\n",
		"journal":           `{"kind":"feth","args":{"name":"feth100"}}` + "\n",
		"devices/net1.json": `{"network_id":"net1","private_key":"secret"}`,
		"pending/p1.json":   `{"key":"p1","private_key":"secret"}`,
	}
	for rel, content := range files {
		p := filepath.Join(oldDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	existingDaemonBin := filepath.Join(newDir, "bin", "lanroamd")
	if err := os.MkdirAll(filepath.Dir(existingDaemonBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existingDaemonBin, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	uid := os.Geteuid()
	if err := migrateStateDir(oldDir, newDir, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("legacy dir still exists after migration: %v", err)
	}
	for _, d := range []string{newDir, filepath.Join(newDir, "devices"), filepath.Join(newDir, "pending")} {
		if err := private.Check(d); err != nil {
			t.Errorf("dir permissions: %v", err)
		}
	}
	for rel, want := range files {
		p := filepath.Join(newDir, rel)
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if string(got) != want {
			t.Errorf("%s: got %q, want %q", rel, got, want)
		}
		if err := private.Check(p); err != nil {
			t.Errorf("%s permissions: %v", rel, err)
		}
	}
	if got, err := os.ReadFile(existingDaemonBin); err != nil || string(got) != "binary" {
		t.Fatalf("bin/lanroamd disturbed: %q %v", got, err)
	}

	if err := migrateStateDir(oldDir, newDir, uid); err != nil {
		t.Fatalf("second migration failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(newDir, "machine-id")); err != nil || string(got) != files["machine-id"] {
		t.Fatalf("state changed on second call: %q %v", got, err)
	}
}

func TestMigrateStateDirPreservesExistingFilesAndRecoversPartialRun(t *testing.T) {
	base := t.TempDir()
	oldDir := filepath.Join(base, "legacy")
	newDir := filepath.Join(base, "new")

	write := func(root, rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(newDir, "machine-id", "new-id\n")
	write(newDir, "devices/net1.json", "new-net1")
	write(oldDir, "machine-id", "old-id\n")
	write(oldDir, "devices/net1.json", "old-net1")
	write(oldDir, "devices/net2.json", "old-net2")
	write(oldDir, "server", "https://admin.example.test\n")

	uid := os.Geteuid()
	if err := migrateStateDir(oldDir, newDir, uid); err != nil {
		t.Fatal(err)
	}
	if err := migrateStateDir(oldDir, newDir, uid); err != nil {
		t.Fatalf("repeat migration failed: %v", err)
	}
	for rel, want := range map[string]string{
		"machine-id":        "new-id\n",
		"devices/net1.json": "new-net1",
		"devices/net2.json": "old-net2",
		"server":            "https://admin.example.test\n",
	} {
		got, err := os.ReadFile(filepath.Join(newDir, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if string(got) != want {
			t.Errorf("%s: got %q, want %q", rel, got, want)
		}
	}
}

func TestMigrateStateDirSkipsMissingAndRejectsUntrustedPaths(t *testing.T) {
	base := t.TempDir()
	uid := os.Geteuid()

	missing := filepath.Join(base, "absent")
	target := filepath.Join(base, "target")
	if err := migrateStateDir(missing, target, uid); err != nil {
		t.Fatalf("absent legacy dir failed: %v", err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("absent legacy dir should not create target: %v", err)
	}

	t.Run("symlink legacy dir", func(t *testing.T) {
		realDir := filepath.Join(base, "real")
		link := filepath.Join(base, "link-old")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		if err := migrateStateDir(link, filepath.Join(base, "dst1"), uid); err == nil {
			t.Fatal("accepted symlink legacy dir")
		}
	})

	t.Run("symlink destination dir", func(t *testing.T) {
		oldDir := filepath.Join(base, "old2")
		realDir := filepath.Join(base, "real2")
		link := filepath.Join(base, "link-new")
		if err := os.MkdirAll(oldDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		if err := migrateStateDir(oldDir, link, uid); err == nil {
			t.Fatal("accepted symlink destination dir")
		}
	})

	t.Run("symlink inside legacy dir", func(t *testing.T) {
		oldDir := filepath.Join(base, "old3")
		secret := filepath.Join(base, "outside")
		if err := os.MkdirAll(oldDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secret, filepath.Join(oldDir, "machine-id")); err != nil {
			t.Fatal(err)
		}
		if err := migrateStateDir(oldDir, filepath.Join(base, "dst3"), uid); err == nil {
			t.Fatal("accepted symlink inside legacy dir")
		}
	})

	t.Run("wrong owner rejected", func(t *testing.T) {
		oldDir := filepath.Join(base, "old4")
		if err := os.MkdirAll(oldDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := migrateStateDir(oldDir, filepath.Join(base, "dst4"), uid+1); err == nil {
			t.Fatal("accepted legacy dir owned by another user")
		}
	})
}

func TestMigratedStateDoesNotComeBackAtALaterStart(t *testing.T) {
	base := t.TempDir()
	oldDir, newDir := filepath.Join(base, "legacy"), filepath.Join(base, "new")
	for _, dir := range []string{oldDir, newDir} {
		if err := os.MkdirAll(filepath.Join(dir, "devices"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "devices", "net1.json"), []byte(dir), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	uid := os.Geteuid()
	if err := migrateStateDir(oldDir, newDir, uid); err != nil {
		t.Fatal(err)
	}
	kept, _ := filepath.Glob(oldDir + ".replaced-*/devices/net1.json")
	if len(kept) != 1 {
		t.Errorf("the older file was not kept: %v", kept)
	}
	device := filepath.Join(newDir, "devices", "net1.json")
	if err := os.Remove(device); err != nil { // as signing out does
		t.Fatal(err)
	}
	if err := migrateStateDir(oldDir, newDir, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(device); !os.IsNotExist(err) {
		t.Errorf("the deleted sign-in came back: %v", err)
	}
}
