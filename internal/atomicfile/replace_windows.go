package atomicfile

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"

	"github.com/applied-chaos/lanroam/internal/private"
)

// Virus scanners and indexers often hold a new file open for a moment, which blocks replacing or removing it.
const (
	retryFor   = 500 * time.Millisecond
	retryEvery = 10 * time.Millisecond
)

// createTemp makes the file private at once when perm keeps others out; Windows has no mode to tighten later.
func createTemp(dir, prefix string, perm os.FileMode) (*os.File, error) {
	if perm&0o077 != 0 {
		return os.CreateTemp(dir, prefix+"*")
	}
	return private.Create(filepath.Join(dir, prefix+rand.Text()))
}

// retryHeld repeats op for a short while when another process may be holding the file.
func retryHeld(op func() error) error {
	for deadline := time.Now().Add(retryFor); ; time.Sleep(retryEvery) {
		err := op()
		held := errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
		if !held || time.Now().After(deadline) {
			return err
		}
	}
}

// Remove deletes path, waiting briefly for another process to let go of it.
func Remove(path string) error {
	return retryHeld(func() error { return os.Remove(path) })
}

// replace renames tmp over path. Windows has no documented directory fsync; write-through is its way to wait
// until the move is on disk.
func replace(tmp, path string) error {
	from, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	err = retryHeld(func() error {
		return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
	})
	if err != nil {
		return &os.LinkError{Op: "rename", Old: tmp, New: path, Err: err}
	}
	return nil
}
