package main

import (
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/windows"
)

var (
	watch    = windows.Watch
	underlay = windows.Underlay
)

func newOS(string) daemon.OS { return windows.New() }
