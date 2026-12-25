package main

import (
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/macos"
)

var watch = macos.Watch

func newOS(string) daemon.OS { return macos.New() }
