package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCheckFolder(t *testing.T) {
	for _, tc := range []struct {
		name               string
		everyUserCanChange string
		safe               bool
	}{
		{name: "only administrators and the installing account", safe: true},
		{name: "folder", everyUserCanChange: "."},
		{name: "program folder", everyUserCanChange: "install"},
		{name: "daemon", everyUserCanChange: `install\lanroamd.exe`},
		{name: "uninstaller", everyUserCanChange: "uninstall.exe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "install"), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{`install\lanroamd.exe`, "uninstall.exe"} {
				if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.everyUserCanChange != "" {
				out, err := exec.Command("icacls", filepath.Join(dir, tc.everyUserCanChange), "/grant", "*S-1-5-32-545:M").CombinedOutput()
				if err != nil {
					t.Fatalf("icacls: %v: %s", err, out)
				}
			}
			_, err := osMain([]string{"check-folder", dir})
			if (err == nil) != tc.safe {
				t.Fatalf("check-folder: %v, want safe %v", err, tc.safe)
			}
		})
	}
}
