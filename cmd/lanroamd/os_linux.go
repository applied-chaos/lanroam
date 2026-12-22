package main

import (
	"os"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/linux"
)

var watch = linux.Watch

// LANROAM_DNS (resolved or resolvconf) and LANROAM_RESOLV_CONF override DNS detection.
func newOS(stateDir string) daemon.OS {
	return &linux.Backend{StateDir: stateDir, DNS: linux.DNSMode(os.Getenv("LANROAM_DNS")), ResolvConf: os.Getenv("LANROAM_RESOLV_CONF")}
}
