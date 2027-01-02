// Package durable renames and removes files so that the change is on disk before it returns.
package durable

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Virus scanners and indexers often hold a new file open for a moment, which blocks replacing or removing it.
const (
	retryFor   = 500 * time.Millisecond
	retryEvery = 10 * time.Millisecond
)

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

// Rename moves from over to. Windows has no documented directory fsync; write-through is its way to wait
// until the move is on disk.
func Rename(from, to string) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	err = retryHeld(func() error {
		return windows.MoveFileEx(f, t, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
	})
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}
