//go:build !windows

package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
)

func createTemp(dir, prefix string, _ os.FileMode) (*os.File, error) {
	return os.CreateTemp(dir, prefix+"*")
}

// Remove deletes path.
func Remove(path string) error { return os.Remove(path) }

// replace renames tmp over path, then fsyncs the directory so the rename survives a power loss.
func replace(tmp, path string) error {
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
