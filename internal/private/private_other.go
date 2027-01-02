//go:build !windows

// Package private creates files and folders that only the service and administrators can open.
package private

import (
	"fmt"
	"os"
	"syscall"
)

// Create makes a new file for writing, private from the moment it exists.
func Create(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

func createOwn(path string) (*os.File, error) { return Create(path) }

// Dir makes path a private folder, tightening it if it already exists looser.
func Dir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

// CheckOwn is Check for a file WriteFile made.
func CheckOwn(path string) error { return Check(path) }

// Check returns an error when anyone but the user running this process can open path.
func Check(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s does not belong to uid %d", path, os.Geteuid())
	}
	want := os.FileMode(0o600)
	if fi.IsDir() {
		want = 0o700
	}
	if fi.Mode().Perm() != want {
		return fmt.Errorf("%s has mode %v, want %v", path, fi.Mode().Perm(), want)
	}
	return nil
}
