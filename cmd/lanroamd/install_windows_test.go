package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func icacls(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %v: %v: %s", args, err, out)
	}
}

// fillFolder puts what the installer checks into dir.
func fillFolder(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(dir, "install"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{`install\lanroamd.exe`, "uninstall.exe"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckFolderAcceptsAFolderOfWindows(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := osMain([]string{"check-folder", sys}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckFolderDoesNotTrustTheAccountThatRunsIt(t *testing.T) {
	dir := t.TempDir()
	fillFolder(t, dir)
	if _, err := osMain([]string{"check-folder", dir}); err == nil {
		t.Fatal("accepted a folder this account's ordinary programs can change")
	}
}

func TestCheckFolder(t *testing.T) {
	if elevated() != nil {
		t.Skip("needs an elevated process, to write to Program Files")
	}
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	self := "*" + user.User.Sid.String()
	const users = "*S-1-5-32-545"
	for _, tc := range []struct {
		name, path string
		args       []string
		safe       bool
	}{
		{name: "only administrators", safe: true},
		{name: "users can change the folder", path: ".", args: []string{"/grant", users + ":M"}},
		{name: "users can change the program folder", path: "install", args: []string{"/grant", users + ":M"}},
		{name: "users can change the daemon", path: `install\lanroamd.exe`, args: []string{"/grant", users + ":M"}},
		{name: "users can change the uninstaller", path: "uninstall.exe", args: []string{"/grant", users + ":M"}},
		{name: "this account can change the daemon", path: `install\lanroamd.exe`, args: []string{"/grant", self + ":M"}},
		{name: "this account owns the daemon", path: `install\lanroamd.exe`, args: []string{"/setowner", self}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp(programs, "lanroam-test-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			fillFolder(t, dir)
			icacls(t, dir, "/setowner", "*S-1-5-32-544", "/T", "/Q")
			icacls(t, dir, "/reset", "/T", "/Q")
			if tc.path != "" {
				icacls(t, append([]string{filepath.Join(dir, tc.path)}, tc.args...)...)
			}
			if _, err := osMain([]string{"check-folder", dir}); (err == nil) != tc.safe {
				t.Fatalf("check-folder: %v, want safe %v", err, tc.safe)
			}
		})
	}
}
