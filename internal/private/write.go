package private

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/applied-chaos/lanroam/internal/durable"
)

// WriteFile replaces path with a new file for the user running this process, who can still open it when no longer
// elevated. It never writes into a file that is there already, which others may have open, or through a link.
func WriteFile(path string, data []byte) error {
	fi, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp-"+rand.Text())
	f, err := createOwn(tmp)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = durable.Rename(tmp, path)
	}
	if err != nil {
		_ = durable.Remove(tmp)
	}
	return err
}
