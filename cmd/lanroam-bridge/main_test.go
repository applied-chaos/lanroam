package main

import (
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/syncproto"
)

func TestRunNamesLanroamEnvVars(t *testing.T) {
	t.Setenv("LANROAM_HOST_BRIDGE", "")
	err := run()
	if err == nil || !strings.Contains(err.Error(), "LANROAM_HOST_BRIDGE") {
		t.Fatalf("run() = %v, want error naming LANROAM_HOST_BRIDGE", err)
	}
	t.Setenv("LANROAM_HOST_BRIDGE", "br0")
	t.Setenv("LANROAM_ADMIN_URL", "")
	t.Setenv("LANROAM_DESIRED_STATE_FILE", "")
	err = run()
	if err == nil || !strings.Contains(err.Error(), "LANROAM_ADMIN_URL") || !strings.Contains(err.Error(), "LANROAM_DESIRED_STATE_FILE") {
		t.Fatalf("run() = %v, want error naming LANROAM_ADMIN_URL and LANROAM_DESIRED_STATE_FILE", err)
	}
}

func TestVersionLine(t *testing.T) {
	if got := versionLine(); got != "lanroam-bridge dev" {
		t.Fatalf("versionLine() = %q", got)
	}
}

func TestInstallMode(t *testing.T) {
	for in, want := range map[string]syncproto.InstallMode{"": "", "native": syncproto.InstallModeNative, "docker": syncproto.InstallModeDocker, "openwrt": syncproto.InstallModeOpenWRT, "snap": ""} {
		t.Setenv("LANROAM_INSTALL_MODE", in)
		if got := installMode(); got != want {
			t.Errorf("LANROAM_INSTALL_MODE=%q: got %q, want %q", in, got, want)
		}
	}
}

func TestValidHostName(t *testing.T) {
	long := strings.Repeat("a", 254)
	for in, want := range map[string]string{"pi-hole": "pi-hole", " pi.lan\n": "pi.lan", "": "", "bad name": "", "-x": "", "a..b": "", long: ""} {
		if got := validHostName(in); got != want {
			t.Errorf("validHostName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRoleNamesTheDesiredStatesRole(t *testing.T) {
	if got := (bridge.Desired{}).Role(); got != "bridge" {
		t.Errorf("Bridge: %q", got)
	}
	if got := (bridge.Desired{Remote: &bridge.RemoteBridge{}}).Role(); got != "remote_bridge" {
		t.Errorf("Remote bridge: %q", got)
	}
}
