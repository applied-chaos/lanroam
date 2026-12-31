package main

import (
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/macos"
)

var (
	watch    = macos.Watch
	underlay = macos.CurrentUnderlay
)

func newOS(string) daemon.OS { return macos.New() }
