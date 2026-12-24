package bridge_test

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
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

const home, remote, host = "lrt-lg-home", "lrt-lg-remote", "lrt-lg-host"

// loopRig links a home bridge and a Remote bridge by VXLAN; without remoteGuard the Remote bridge cannot pause.
func loopRig(t *testing.T, remoteGuard bool) (map[string]netns.NsHandle, map[string]*bridge.LoopGuard) {
	t.Helper()
	nss, start := loopRigStopped(t, remoteGuard)
	return nss, start()
}

func loopRigStopped(t *testing.T, remoteGuard bool) (map[string]netns.NsHandle, func() map[string]*bridge.LoopGuard) {
	t.Helper()
	if os.Getenv("LANROAM_NETLINK_TESTS") == "" {
		t.Skip("set LANROAM_NETLINK_TESTS=1 (root needed)")
	}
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
	for _, n := range []string{home, remote} {
		within(t, nss[n], func() {
			k, err := bridge.NewNetlink("br0")
			must(t, err)
			defer func() { _ = k.Close() }()
			must(t, k.Apply(bridge.SetBridgeRules{Rules: bridge.BridgeRules{DropLANBeacons: true}}))
		})
	}

	return nss, func() map[string]*bridge.LoopGuard { return startGuards(t, nss, remoteGuard) }
}

func startGuards(t *testing.T, nss map[string]netns.NsHandle, remoteGuard bool) map[string]*bridge.LoopGuard {
	t.Helper()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	guards := map[string]*bridge.LoopGuard{}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	roles := map[string]bridge.Role{home: bridge.RoleBridge, remote: bridge.RoleRemoteBridge}
	if !remoteGuard {
		delete(roles, remote)
	}
	keys := map[string]wgtypes.Key{}
	for _, n := range []string{home, remote} {
		k, err := wgtypes.GeneratePrivateKey()
		must(t, err)
		keys[n] = k
	}
	peerOf := map[string]string{home: remote, remote: home}
	for n, role := range roles {
		g := bridge.NewLoopGuard("br0", keys[n], log.With("node", n))
		g.SetRole(role)
		peer := bridge.Peer{Key: keys[peerOf[n]].PublicKey(), Link: bridge.RemoteBridgeLink{VNI: 11}}
		if role == bridge.RoleRemoteBridge {
			peer.Link = bridge.BridgeLink{VNI: 11}
		}
		g.SetPeers(bridge.Desired{Peers: []bridge.Peer{peer}})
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
	return guards
}

func runGuard(t *testing.T, ns netns.NsHandle, role bridge.Role, key wgtypes.Key, d bridge.Desired) (g *bridge.LoopGuard, stop func()) {
	t.Helper()
	g = bridge.NewLoopGuard("br0", key, slog.New(slog.NewTextHandler(os.Stderr, nil)).With("role", role))
	g.SetRole(role)
	g.SetPeers(d)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	go func() {
		defer close(done)
		within(t, ns, func() {
			if err := g.Run(ctx); err != nil {
				t.Error(err)
			}
		})
	}()
	return g, stop
}

func bridgePortState(t *testing.T, ns, port string) string {
	t.Helper()
	return linkPortState(t, port, "-n", ns)
}

func linkPortState(t *testing.T, port string, ipArgs ...string) string {
	t.Helper()
	out, err := exec.Command("ip", append(ipArgs, "-d", "link", "show", port)...).CombinedOutput()
	must(t, err)
	_, after, ok := strings.Cut(string(out), "bridge_slave state ")
	if !ok {
		return ""
	}
	return strings.Fields(after)[0]
}

func rxPackets(t *testing.T, ns netns.NsHandle, link string) uint64 {
	t.Helper()
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	l, err := h.LinkByName(link)
	must(t, err)
	return l.Attrs().Statistics.RxPackets
}

func waitFor(t *testing.T, what string, limit time.Duration, f func() bool) time.Duration {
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

func addSecondCable(t *testing.T) {
	ipIn(t, "link", "add", "lh", "netns", home, "type", "veth", "peer", "name", "lr", "netns", remote)
	ipIn(t, "-n", home, "link", "set", "lh", "master", "br0", "up")
	ipIn(t, "-n", remote, "link", "set", "lr", "master", "br0", "up")
}

func TestNetlinkLoopGuardPausesALoopedRemoteBridge(t *testing.T) {
	nss, guards := loopRig(t, true)
	portState := func() string { return bridgePortState(t, remote, bridge.PortName(11)) }
	time.Sleep(2 * bridge.BeaconInterval)
	waitFor(t, "open tunnel", 5*time.Second, func() bool { return portState() == "forwarding" })
	if guards[remote].Detected() || portState() != "forwarding" {
		t.Fatalf("loop reported without a loop: port %s", portState())
	}
	addSecondCable(t)
	took := waitFor(t, "Loop detected", 15*time.Second, guards[remote].Detected)
	t.Logf("loop detected %s after the second cable", took)
	if s := portState(); s != "disabled" {
		t.Fatalf("tunnel port is %s while looped", s)
	}
	if guards[home].Detected() {
		t.Fatal("the home bridge paused")
	}
	hostBefore, homeBefore := rxPackets(t, nss[host], "h0"), rxPackets(t, nss[home], "lh")
	time.Sleep(time.Second)
	if n := rxPackets(t, nss[host], "h0") - hostBefore; n > 20 {
		t.Fatalf("the remote LAN host got %d frames in a second with the loop paused", n)
	}
	if n := rxPackets(t, nss[home], "lh") - homeBefore; n > 20 {
		t.Fatalf("the home bridge got %d frames in a second on the second cable with the loop paused", n)
	}

	ipIn(t, "-n", home, "link", "del", "lh")
	took = waitFor(t, "loop clear", 10*time.Second, func() bool { return !guards[remote].Detected() })
	t.Logf("loop cleared %s after the cable came out", took)
	if s := portState(); s != "forwarding" {
		t.Fatalf("tunnel port is %s after the loop cleared", s)
	}
}

// The loop is there before the guards start, as when a Remote bridge connects to a LAN already joined to home.
func TestNetlinkRemoteBridgeNeverForwardsIntoALoopThatIsAlreadyThere(t *testing.T) {
	nss, start := loopRigStopped(t, true)
	within(t, nss[remote], func() {
		must(t, bridge.SetPortForwarding(bridge.PortName(11), false))
	})
	addSecondCable(t)
	before := rxPackets(t, nss[host], "h0")
	guards := start()
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if s := bridgePortState(t, remote, bridge.PortName(11)); s != "disabled" {
			t.Fatalf("tunnel port went %s with a loop in place", s)
		}
	}
	if !guards[remote].Detected() {
		t.Fatal("the loop was not reported")
	}
	if n := rxPackets(t, nss[host], "h0") - before; n > 60 {
		t.Fatalf("the remote LAN host got %d frames in 4s, so frames went round", n)
	}
	ipIn(t, "-n", home, "link", "del", "lh")
	waitFor(t, "forwarding", 10*time.Second, func() bool { return bridgePortState(t, remote, bridge.PortName(11)) == "forwarding" })
}

func TestNetlinkBridgeReportsTheTunnelALoopCameBackThrough(t *testing.T) {
	_, guards := loopRig(t, false)
	looped := func() bool { return guards[home].LoopedTunnels()[11] }
	time.Sleep(2 * bridge.BeaconInterval)
	if len(guards[home].LoopedTunnels()) != 0 {
		t.Fatalf("loop reported without a loop: %v", guards[home].LoopedTunnels())
	}
	addSecondCable(t)
	t.Logf("the Bridge reported the loop %s after the second cable", waitFor(t, "Bridge loop report", 3*time.Second, looped))
	if guards[home].Detected() {
		t.Fatal("the Bridge paused")
	}
	ipIn(t, "-n", home, "link", "del", "lh")
	t.Logf("the Bridge cleared it %s after the cable came out", waitFor(t, "Bridge loop clear", 10*time.Second, func() bool { return !looped() }))
}
