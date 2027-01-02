package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/private"
)

const (
	defaultStateDir = "/Library/Application Support/LANRoam"
	legacyStateDir  = "/var/lib/lanroam"
)

func stateDir() (string, error) {
	return resolveStateDir(os.Getenv("LANROAM_STATE_DIR"), legacyStateDir, defaultStateDir, os.Geteuid())
}

func resolveStateDir(envDir, oldDir, newDir string, euid int) (string, error) {
	if envDir != "" {
		return envDir, nil
	}
	if euid == 0 {
		if err := migrateStateDir(oldDir, newDir, 0); err != nil {
			return "", err
		}
	}
	return newDir, nil
}

// migrateStateDir moves legacy state into newDir, which already holds bin/lanroamd on macOS installs.
func migrateStateDir(oldDir, newDir string, requireOwner int) error {
	fi, err := os.Lstat(oldDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("legacy state path %s is not a directory", oldDir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != requireOwner {
		return fmt.Errorf("legacy state directory %s is not owned by uid %d", oldDir, requireOwner)
	}
	if dfi, err := os.Lstat(newDir); err == nil {
		if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
			return fmt.Errorf("state path %s is not a directory", newDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := private.Dir(newDir); err != nil {
		return err
	}
	if err := migrateTree(oldDir, newDir); err != nil {
		return err
	}
	if err := retire(oldDir); err != nil {
		return err
	}
	slog.Info("migrated state directory", "from", oldDir, "to", newDir)
	return nil
}

// retire removes the legacy directory, or renames it when it still holds files that newDir already had. Left in place,
// those would come back at a later start once the newer ones were deleted, such as by signing out of a Network.
func retire(dir string) error {
	if err := removeIfEmpty(dir); err != nil {
		return err
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return os.Rename(dir, dir+".replaced-"+strconv.FormatInt(time.Now().UnixNano(), 36))
}

func migrateTree(src, dst string) error {
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range ents {
		sp, dp := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		fi, err := os.Lstat(sp)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to migrate symlink %s", sp)
		}
		if fi.IsDir() {
			if dfi, err := os.Lstat(dp); err == nil {
				if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
					return fmt.Errorf("state path %s is not a directory", dp)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := private.Dir(dp); err != nil {
				return err
			}
			if err := migrateTree(sp, dp); err != nil {
				return err
			}
			if err := removeIfEmpty(sp); err != nil {
				return err
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to migrate non-regular file %s", sp)
		}
		if err := movePrivateFile(sp, dp); err != nil {
			return err
		}
	}
	return nil
}

func movePrivateFile(src, dst string) error {
	if _, err := os.Lstat(dst); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// First, as a crash after the move would leave the mode as it was.
	if err := os.Chmod(src, 0o600); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	} else if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(dst, b, 0o600); err != nil {
		return err
	}
	return os.Remove(src)
}

func removeIfEmpty(dir string) error {
	err := os.Remove(dir)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}
