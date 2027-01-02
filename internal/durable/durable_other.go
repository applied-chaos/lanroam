//go:build !windows

// Package durable renames and removes files so that the change is on disk before it returns.
package durable

import (
	"errors"
	"os"
	"path/filepath"
)

// Remove deletes path, and fsyncs the directory so it stays deleted after a power loss.
func Remove(path string) error {
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// Rename moves from over to, in the same directory, then fsyncs it so the rename survives a power loss.
func Rename(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	return syncDir(filepath.Dir(to))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
