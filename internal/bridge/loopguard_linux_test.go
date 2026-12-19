package bridge_test

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
)

func ipIn(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// TestNetlinkLoopGuardPausesALoopedRemoteBridge links a home bridge and a Remote bridge by VXLAN, then adds a second
// cable between their LANs.
func TestNetlinkLoopGuardPausesALoopedRemoteBridge(t *testing.T) {
	if os.Getenv("LANROAM_NETLINK_TESTS") == "" {
		t.Skip("set LANROAM_NETLINK_TESTS=1 (root needed)")
	}
	home, remote, host := "lrt-lg-home", "lrt-lg-remote", "lrt-lg-host"
	nss := map[string]netns.NsHandle{}
	for _, n := range []string{home, remote, host} {
		nss[n] = namedNetns(t, n)
	}
	ipIn(t, "link", "add", "uh", "netns", home, "type", "veth", "peer", "name", "ur", "netns", remote)
	for n, side := range map[string][2]string{home: {"uh", "10.99.0.1"}, remote: {"ur", "10.99.0.2"}} {
		far := map[string]string{home: "10.99.0.2", remote: "10.99.0.1"}[n]
		ipIn(t, "-n", n, "addr", "add", side[1]+"/24", "dev", side[0])
		ipIn(t, "-n", n, "link", "set", side[0], "up")
		ipIn(t, "-n", n, "link", "add", "br0", "type", "bridge")
		ipIn(t, "-n", n, "link", "set", "br0", "up")
		ipIn(t, "-n", n, "link", "add", bridge.PortName(11), "type", "vxlan", "id", "11", "local", side[1], "remote", far, "dstport", "4789")
		ipIn(t, "-n", n, "link", "set", bridge.PortName(11), "master", "br0", "up")
	}
	ipIn(t, "link", "add", "h0", "netns", host, "type", "veth", "peer", "name", "rl", "netns", remote)
	ipIn(t, "-n", remote, "link", "set", "rl", "master", "br0", "up")
	ipIn(t, "-n", host, "link", "set", "h0", "up")

	remoteDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(remoteDir, "desired-state.json"), []byte(remoteJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	guards := map[string]*bridge.LoopGuard{}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	for n, dir := range map[string]string{home: t.TempDir(), remote: remoteDir} {
		k, err := wgtypes.GeneratePrivateKey()
		must(t, err)
		g := bridge.NewLoopGuard("br0", dir, k.PublicKey(), log.With("node", n))
		guards[n] = g
		wg.Add(1)
		go func() {
			defer wg.Done()
			within(t, nss[n], func() {
				if err := g.Run(ctx); err != nil {
					t.Error(err)
				}
			})
		}()
	}
	portState := func() string {
		out, err := exec.Command("ip", "-n", remote, "-d", "link", "show", bridge.PortName(11)).CombinedOutput()
		must(t, err)
		f := strings.Fields(string(out))
		for i, w := range f {
			if w == "state" && i+1 < len(f) && strings.ToLower(f[i+1]) == f[i+1] {
				return f[i+1]
			}
		}
		return ""
	}
	hostRx := func() uint64 {
		h, err := netlink.NewHandleAt(nss[host])
		must(t, err)
		defer h.Close()
		l, err := h.LinkByName("h0")
		must(t, err)
		return l.Attrs().Statistics.RxPackets
	}
	waitFor := func(what string, limit time.Duration, f func() bool) time.Duration {
		t.Helper()
		start := time.Now()
		for time.Since(start) < limit {
			if f() {
				return time.Since(start)
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("no %s within %s", what, limit)
		return 0
	}

	time.Sleep(2 * bridge.BeaconInterval)
	if guards[remote].Detected() || portState() != "forwarding" {
		t.Fatalf("loop reported without a loop: port %s", portState())
	}
	ipIn(t, "link", "add", "lh", "netns", home, "type", "veth", "peer", "name", "lr", "netns", remote)
	ipIn(t, "-n", home, "link", "set", "lh", "master", "br0", "up")
	ipIn(t, "-n", remote, "link", "set", "lr", "master", "br0", "up")
	took := waitFor("Loop detected", 3*time.Second, guards[remote].Detected)
	t.Logf("loop detected %s after the second cable", took)
	if s := portState(); s != "disabled" {
		t.Fatalf("tunnel port is %s while looped", s)
	}
	if guards[home].Detected() {
		t.Fatal("the home bridge paused")
	}
	before := hostRx()
	time.Sleep(time.Second)
	if n := hostRx() - before; n > 20 {
		t.Fatalf("the remote LAN host got %d frames in a second with the loop paused", n)
	}

	ipIn(t, "-n", home, "link", "del", "lh")
	took = waitFor("loop clear", 10*time.Second, func() bool { return !guards[remote].Detected() })
	t.Logf("loop cleared %s after the cable came out", took)
	if s := portState(); s != "forwarding" {
		t.Fatalf("tunnel port is %s after the loop cleared", s)
	}
}
