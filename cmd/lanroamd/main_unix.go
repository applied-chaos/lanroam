//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
)

// osMain runs "unblock", for the service manager to call after lanroamd stops for any reason, and for users.
func osMain(args []string) (handled bool, err error) {
	if len(args) != 1 || args[0] != "unblock" {
		return false, nil
	}
	if sock := getenv("LANROAM_SOCKET", ipc.DefaultSocket); daemon.Running(sock) {
		return true, fmt.Errorf("lanroamd is running on %s: use lanroam down, or stop it first", sock)
	}
	dir, err := stateDir()
	if err != nil {
		return true, errors.Join(err, newOS("").Release(context.Background()))
	}
	return true, daemon.Unblock(context.Background(), dir, newOS(dir))
}

func exitCode(error) int { return 1 }

func removeSocket(path string) { _ = os.Remove(path) }
