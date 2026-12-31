package main

import (
	"os/exec"

	"golang.org/x/sys/windows"
)

// opener returns nil when elevated, so that a browser is never run with administrator rights.
func opener() func(string) error {
	if windows.GetCurrentProcessToken().IsElevated() {
		return nil
	}
	return func(url string) error { return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start() }
}
