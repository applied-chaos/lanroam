package main

import (
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/macos"
)

func osBackend() daemon.OS { return macos.New() }
