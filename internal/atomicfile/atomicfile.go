// Package atomicfile replaces files so a crash leaves either the old or the new content.
package atomicfile

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/applied-chaos/lanroam/internal/durable"
)

// Write replaces path with data (mode perm): temp file, fsync, then a rename that is on disk when Write returns.
func Write(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := createTemp(dir, "."+filepath.Base(path)+".tmp-", perm)
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = errors.Join(f.Chmod(perm), write(f, data))
	if err == nil {
		err = durable.Rename(tmp, path)
	}
	if err != nil {
		_ = Remove(tmp)
	}
	return err
}

// Remove deletes path, and returns once it would stay deleted after a power loss.
func Remove(path string) error { return durable.Remove(path) }

func write(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
