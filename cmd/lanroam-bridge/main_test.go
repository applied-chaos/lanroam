package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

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

func TestLocalFileRemovesPeersWhenItsCacheCannotBeSaved(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir, file := t.TempDir(), filepath.Join(t.TempDir(), "state.json")
	store, _, err := openPSKs(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	k := bridge.NewFake()
	cfg := bridge.Config{PrivateKey: key, ListenPort: 51820, HostBridge: "br0"}
	guard := bridge.NewLoopGuard("br0", key, slog.New(slog.DiscardHandler))
	if err := errors.Join(k.Apply(bridge.CreateLink{}), k.Apply(bridge.SetPeer{Key: key.PublicKey()}),
		os.WriteFile(file, []byte(`{"subnet":"10.200.0.0/24","mtu":1420,"keepalive":25,"peers":[]}`), 0o600),
		os.MkdirAll(filepath.Join(dir, "desired-state.json", "blocked"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := reconcileFile(k, cfg, store, guard, dir, file); err == nil {
		t.Error("the failed save was not reported")
	}
	if peers, err := k.Peers(); err != nil || len(peers) != 0 {
		t.Fatalf("peers %v, err %v: want none", peers, err)
	}
	if cur, _ := k.Current(); !cur.Up {
		t.Error("the rest of the state was not applied")
	}
}

func TestStartRemovesARevokedBridgesPeersWhateverElseFails(t *testing.T) {
	for name, damage := range map[string]func(dir string, k *bridge.Fake) error{
		"damaged preshared keys": func(dir string, _ *bridge.Fake) error {
			return os.WriteFile(filepath.Join(dir, "psk-state.json"), []byte("{"), 0o600)
		},
		"damaged private key": func(dir string, _ *bridge.Fake) error {
			return os.WriteFile(filepath.Join(dir, "wg.key"), []byte("x"), 0o600)
		},
		"no host bridge": func(_ string, k *bridge.Fake) error {
			k.NoHostBridge = true
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, k := t.TempDir(), bridge.NewFake()
			if err := errors.Join(k.Apply(bridge.CreateLink{}), k.Apply(bridge.SetPeer{Key: wgtypes.Key{1}}), damage(dir, k)); err != nil {
				t.Fatal(err)
			}
			if err := serve(k, settings{dataDir: dir, hostBridge: "br0", adminURL: "http://127.0.0.1:0", port: 51820}); err == nil {
				t.Fatal("started")
			}
			if peers, err := k.Peers(); err != nil || len(peers) != 0 {
				t.Fatalf("peers %v, err %v: want none", peers, err)
			}
		})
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
