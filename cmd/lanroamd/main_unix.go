//go:build !windows

package main

import (
	"context"
	"os"
)

// osMain runs "unblock", for the service manager to call after lanroamd stops for any reason.
func osMain(args []string) (handled bool, err error) {
	if len(args) != 1 || args[0] != "unblock" {
		return false, nil
	}
	return true, newOS("").Release(context.Background())
}

func exitCode(error) int { return 1 }

func removeSocket(path string) { _ = os.Remove(path) }
