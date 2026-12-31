//go:build !windows

package main

import (
	"os"
	"os/exec"
	"runtime"
)

// opener returns nil as root, so that a browser is never run as root, and where there is no desktop to show one.
func opener() func(string) error {
	if os.Geteuid() == 0 {
		return nil
	}
	name := "open"
	if runtime.GOOS != "darwin" {
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return nil
		}
		name = "xdg-open"
	}
	return func(url string) error { return exec.Command(name, url).Start() }
}
