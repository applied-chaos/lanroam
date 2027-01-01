package main

import (
	"context"
	"os"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/linux"
)

// LANROAM_DNS (resolved or resolvconf) and LANROAM_RESOLV_CONF override DNS detection.
func newOS(stateDir string) daemon.OS { return backend(stateDir) }

func watch(ctx context.Context) <-chan daemon.Underlay { return backend("").Watch(ctx) }

func underlay(context.Context) daemon.Underlay { return linux.CurrentUnderlay() }

func backend(stateDir string) *linux.Backend {
	return &linux.Backend{StateDir: stateDir, DNS: linux.DNSMode(os.Getenv("LANROAM_DNS")), ResolvConf: os.Getenv("LANROAM_RESOLV_CONF")}
}
