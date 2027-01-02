package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/psk"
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
			if err := serve(t.Context(), k, settings{dataDir: dir, hostBridge: "br0", adminURL: "http://127.0.0.1:0", port: 51820}); err == nil {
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
	for in, want := range map[string]syncproto.InstallMode{"openwrt": syncproto.InstallModeOpenWRT} {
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

func setDaemonEnv(t *testing.T) (dataDir string) {
	t.Helper()
	dir := t.TempDir()
	for name, v := range map[string]string{"LANROAM_DATA_DIR": dir, "LANROAM_HOST_BRIDGE": "br0", "LANROAM_ADMIN_URL": "http://127.0.0.1:0", "LANROAM_DESIRED_STATE_FILE": ""} {
		t.Setenv(name, v)
	}
	return dir
}

func TestUnknownCommandsPrintUsageAndStartNothing(t *testing.T) {
	for _, args := range [][]string{{"statsu"}, {"--verbose"}, {""}, {"status", "now"}, {"health", "--json"}} {
		dir := setDaemonEnv(t)
		var out, errOut bytes.Buffer
		if code := runCommand(args, &out, &errOut); code != 2 {
			t.Errorf("%q: exit code %d, want 2", args, code)
		}
		if !strings.Contains(errOut.String(), "Usage: lanroam-bridge") || out.Len() != 0 {
			t.Errorf("%q: stdout %q, stderr %q: want usage on stderr only", args, out.String(), errOut.String())
		}
		if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
			t.Errorf("%q: the daemon started: %v, %v", args, left, err)
		}
	}
}

func TestHelpPrintsUsage(t *testing.T) {
	for _, arg := range []string{"--help", "-h", "help"} {
		setDaemonEnv(t)
		var out, errOut bytes.Buffer
		if code := runCommand([]string{arg}, &out, &errOut); code != 0 {
			t.Errorf("%s: exit code %d, want 0", arg, code)
		}
		if !strings.Contains(out.String(), "Usage: lanroam-bridge") || !strings.Contains(out.String(), "status") || errOut.Len() != 0 {
			t.Errorf("%s: stdout %q, stderr %q: want usage on stdout", arg, out.String(), errOut.String())
		}
	}
}

func TestNoArgumentsStartTheDaemon(t *testing.T) {
	t.Setenv("LANROAM_HOST_BRIDGE", "")
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	if code := runCommand(nil, &bytes.Buffer{}, &bytes.Buffer{}); code != 1 || !strings.Contains(log.String(), "LANROAM_HOST_BRIDGE is required") {
		t.Fatalf("exit code %d, log %q: want the daemon's own error", code, log.String())
	}
}

const deviceKey = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func reconciledBridgeWithOneDevice(t *testing.T) (*bridge.Fake, settings) {
	t.Helper()
	dir, file := t.TempDir(), filepath.Join(t.TempDir(), "state.json")
	key, err := bridge.LoadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, kemPub, err := openPSKs(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	device, err := wgtypes.ParseKey(deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	ct, _, err := psk.Encapsulate(kemPub, psk.Peers{Device: device, Bridge: key.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	state := `{"subnet":"10.200.0.0/24","mtu":1420,"keepalive":25,"peers":[{"public_key":"` + deviceKey + `","address":"10.200.0.5","psk":"` + ct + `"}]}`
	if err := os.WriteFile(file, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	k, s := bridge.NewFake(), settings{dataDir: dir, hostBridge: "br0", port: 51820}
	if err := reconcileFile(k, s.config(key), store, bridge.NewLoopGuard("br0", key, slog.New(slog.DiscardHandler)), dir, file); err != nil {
		t.Fatal(err)
	}
	return k, s
}

func TestStatusReportsTheRoleTheKernelAndEachHandshake(t *testing.T) {
	k, s := reconciledBridgeWithOneDevice(t)
	var out bytes.Buffer
	if err := status(k, s, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Role:    bridge\n", "Kernel:  matches the desired state\n", deviceKey, "10.200.0.5", "never"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}

	device, _ := wgtypes.ParseKey(deviceKey)
	k.SetStats(device, time.Now().Add(-90*time.Second), 1, 1)
	out.Reset()
	if err := status(k, s, &out); err != nil || !strings.Contains(out.String(), "1m30s ago") {
		t.Errorf("err %v, want a handshake 1m30s ago in:\n%s", err, out.String())
	}
}

func TestStatusOfAKernelThatDiffersFailsAndChangesNothing(t *testing.T) {
	k, s := reconciledBridgeWithOneDevice(t)
	device, _ := wgtypes.ParseKey(deviceKey)
	if err := k.Apply(bridge.RemovePeer{Key: device}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := status(k, s, &out); err == nil {
		t.Error("a kernel that differs was reported as healthy")
	}
	if !strings.Contains(out.String(), "Role:    bridge\n") || !strings.Contains(out.String(), "differs from desired") || !strings.Contains(out.String(), deviceKey) {
		t.Errorf("incomplete report:\n%s", out.String())
	}
	if peers, _ := k.Peers(); len(peers) != 0 {
		t.Error("the missing peer was put back")
	}
}

func TestStatusAndHealthCreateNoKeys(t *testing.T) {
	_, s := reconciledBridgeWithOneDevice(t)
	for _, name := range []string{"wg.key", "kem.key"} {
		if err := os.Remove(filepath.Join(s.dataDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := status(bridge.NewFake(), s, &bytes.Buffer{}); err == nil {
		t.Error("status reported on a Bridge with no keys")
	}
	if _, err := health(bridge.NewFake(), s); err == nil {
		t.Error("health passed on a Bridge with no keys")
	}
	for _, name := range []string{"wg.key", "kem.key"} {
		if _, err := os.Stat(filepath.Join(s.dataDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was created", name)
		}
	}
}

func TestOnOpenWRTAPlainShellUsesTheServicesSettings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs a shell script, and the Bridge does not run on Windows")
	}
	script := filepath.Join(t.TempDir(), "lanroam")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"init $*\"\nexit 3\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := openWRTInitScript
	openWRTInitScript = script
	defer func() { openWRTInitScript = old }()
	t.Setenv("LANROAM_HOST_BRIDGE", "")
	for arg, want := range map[string]string{"status": "init bridge_status\n", "health": "init health\n"} {
		var out bytes.Buffer
		if code := runCommand([]string{arg}, &out, &bytes.Buffer{}); code != 3 || out.String() != want {
			t.Errorf("%s: exit code %d, output %q: want the init script's, %q", arg, code, out.String(), want)
		}
	}

	t.Setenv("LANROAM_HOST_BRIDGE", "br0")
	t.Setenv("LANROAM_DATA_DIR", "")
	if code := runCommand([]string{"status"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 3 {
		t.Errorf("with only the host bridge set: exit code %d, want the init script's", code)
	}

	t.Setenv("LANROAM_DATA_DIR", t.TempDir())
	var out bytes.Buffer
	if code := runCommand([]string{"status"}, &out, &bytes.Buffer{}); code != 1 || out.Len() != 0 {
		t.Errorf("exit code %d, output %q: want the settings given, not the init script", code, out.String())
	}
}
