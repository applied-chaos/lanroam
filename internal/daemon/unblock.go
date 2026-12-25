package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/applied-chaos/lanroam/internal/journal"
)

// Unblock puts the computer back on the local network after a run that ended without cleaning up and may not start
// again. Unlike a start, it carries on past what it cannot undo, which stays in the journal. No daemon may be running.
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
	for _, op := range slices.Backward(j.Pending()) {
		err := sys.Undo(ctx, op)
		if err == nil {
			err = j.Complete(op.ID)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("undo %s: %w", op.Kind, err))
		}
	}
	return errors.Join(errs...)
}
