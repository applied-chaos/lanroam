package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/applied-chaos/lanroam/internal/journal"
)

// Unblock puts the computer back on the local network after a run that ended without cleaning up and may not start
// again. What it cannot undo stays in the journal. No daemon may be running.
func Unblock(ctx context.Context, stateDir string, sys OS) error {
	errs := []error{sys.Release(ctx)}
	path := filepath.Join(stateDir, "journal")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return errors.Join(errs...)
	}
	j, err := journal.Open(path)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	defer func() { _ = j.Close() }()
	return errors.Join(append(errs, j.Replay(func(op journal.Op) error { return sys.Undo(ctx, op) }))...)
}
