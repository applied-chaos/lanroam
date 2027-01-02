// Package e2e drives the built lanroam CLI and lanroamd against a real Bridge in network namespaces.
//
// It needs root, iproute2, dnsmasq, ping, tcpdump and nft, so it only runs when LANROAM_E2E=1.
package e2e

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netns"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

const (
	nsLAN, nsBridge, nsClient = "lre-lan", "lre-bridge", "lre-client"
	originalResolv            = "nameserver 9.9.9.9\n"
	localIPv6Host             = "2001:db8:113::1" // on the Client's physical network
)

var builtBinDir string

func TestMain(m *testing.M) { os.Exit(run(m)) }

func run(m *testing.M) int {
	if os.Getenv("LANROAM_E2E") == "" {
		return m.Run()
	}
	dir, err := os.MkdirTemp("", "lanroam-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	build := exec.Command("go", "build", "-o", dir+"/", "github.com/applied-chaos/lanroam/cmd/lanroam",
		"github.com/applied-chaos/lanroam/cmd/lanroamd", "github.com/applied-chaos/lanroam/cmd/lanroam-bridge")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "%v: %v\n%s", build, err, out)
		return 1
	}
	builtBinDir = dir
	return m.Run()
}

type rig struct {
	t      *testing.T
	dir    string
	admin  *testadmin.Admin
	state  string
	sock   string
	resolv string // default a file only lanroamd uses
	conf   string // what resolv holds before connecting; default originalResolv
	daemon *proc
}

type proc struct {
	cmd  *exec.Cmd
	out  *lockedBuf
	done chan struct{}
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func try(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func inNS(ns string, args ...string) *exec.Cmd {
	return exec.Command("ip", append([]string{"netns", "exec", ns}, args...)...)
}

func start(t *testing.T, ns string, env []string, name string, args ...string) *proc {
	t.Helper()
	cmd := inNS(ns, append([]string{name}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	p := &proc{cmd: cmd, out: &lockedBuf{}, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = p.out, p.out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = cmd.Wait(); close(p.done) }()
	t.Cleanup(func() { p.kill(); t.Logf("%s output:\n%s", filepath.Base(name), p.out.String()) })
	return p
}

// kill stops the process and everything it started in the namespace.
func (p *proc) kill() {
	_ = exec.Command("pkill", "-KILL", "-P", fmt.Sprint(p.cmd.Process.Pid)).Run()
	_ = p.cmd.Process.Kill()
	<-p.done
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func newRig(t *testing.T) *rig {
	t.Helper()
	if os.Getenv("LANROAM_E2E") == "" {
		t.Skip("set LANROAM_E2E=1 (root, iproute2, dnsmasq, ping, tcpdump and nft needed)")
	}
	r := &rig{t: t, dir: t.TempDir()}
	r.topology()
	return r
}

func (r *rig) topology() {
	t := r.t
	for _, ns := range []string{nsLAN, nsBridge, nsClient} {
		_, _ = try("ip", "netns", "del", ns)
		sh(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { _, _ = try("ip", "netns", "del", ns) })
		sh(t, "ip", "-n", ns, "link", "set", "lo", "up")
	}
	sh(t, "ip", "link", "add", "lan0", "netns", nsLAN, "type", "veth", "peer", "name", "br-lan", "netns", nsBridge)
	sh(t, "ip", "-n", nsLAN, "addr", "add", "192.168.160.1/24", "dev", "lan0")
	sh(t, "ip", "-n", nsLAN, "addr", "add", "192.168.160.20/24", "dev", "lan0")
	sh(t, "ip", "-n", nsLAN, "addr", "add", "198.51.100.7/32", "dev", "lo")
	sh(t, "ip", "-n", nsLAN, "addr", "add", "fd00:160::1/64", "dev", "lan0", "nodad")
	sh(t, "ip", "-n", nsLAN, "addr", "add", "fd00:160::20/64", "dev", "lan0", "nodad")
	sh(t, "ip", "-n", nsLAN, "addr", "add", "2001:db8:198::7/128", "dev", "lo", "nodad")
	sh(t, "ip", "-n", nsLAN, "link", "set", "lan0", "up")
	sh(t, "ip", "-n", nsBridge, "link", "add", "br0", "type", "bridge")
	sh(t, "ip", "-n", nsBridge, "link", "set", "br-lan", "master", "br0")
	sh(t, "ip", "-n", nsBridge, "link", "set", "br-lan", "up")
	sh(t, "ip", "-n", nsBridge, "link", "set", "br0", "up")
	sh(t, "ip", "link", "add", "cu0", "netns", nsClient, "type", "veth", "peer", "name", "bu0", "netns", nsBridge)
	sh(t, "ip", "-n", nsBridge, "addr", "add", "203.0.113.1/24", "dev", "bu0")
	sh(t, "ip", "-n", nsClient, "addr", "add", "203.0.113.2/24", "dev", "cu0")
	sh(t, "ip", "-n", nsBridge, "addr", "add", "2001:db8:113::1/64", "dev", "bu0", "nodad")
	sh(t, "ip", "-n", nsClient, "addr", "add", "2001:db8:113::2/64", "dev", "cu0", "nodad")
	sh(t, "ip", "-n", nsBridge, "link", "set", "bu0", "up")
	sh(t, "ip", "-n", nsClient, "link", "set", "cu0", "up")
	sh(t, "ip", "-n", nsClient, "route", "add", "default", "via", "203.0.113.1")
	// a physical IPv6 default that Full mode must override and Subnet mode must leave alone
	sh(t, "ip", "-n", nsClient, "-6", "route", "add", "default", "via", "2001:db8:113::1", "metric", "100")
	// a second physical path (a Wi-Fi to Ethernet move) that the Client switches to; the Bridge hears it on bu1
	sh(t, "ip", "link", "add", "cu1", "netns", nsClient, "type", "veth", "peer", "name", "bu1", "netns", nsBridge)
	sh(t, "ip", "-n", nsBridge, "addr", "add", "203.0.114.1/24", "dev", "bu1")
	sh(t, "ip", "-n", nsClient, "addr", "add", "203.0.114.2/24", "dev", "cu1")
	sh(t, "ip", "-n", nsBridge, "link", "set", "bu1", "up")
	sh(t, "ip", "-n", nsClient, "link", "set", "cu1", "up")

	start(t, nsLAN, nil, "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--interface=lan0", "--bind-interfaces",
		"--dhcp-range=192.168.160.50,192.168.160.100,12h", "--dhcp-option=3,192.168.160.1", "--dhcp-option=6,192.168.160.1",
		"--domain=home.lan", "--address=/nas.home.lan/192.168.160.20", "--no-resolv", "--no-hosts", "--dhcp-authoritative",
		"--enable-ra", "--dhcp-range=fd00:160::,ra-only", "--dhcp-leasefile="+filepath.Join(r.dir, "leases"), "--pid-file=", "--log-dhcp", "--log-facility=-")
}

// adminInClient starts the fake Admin listening inside the Client namespace, where lanroamd can reach it.
func (r *rig) adminInClient(bridgeKey, bridgeKEM string) {
	t := r.t
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := netns.Set(orig); err != nil {
			t.Errorf("leave the namespace: %v", err)
		}
		_ = orig.Close()
	}()
	ns, err := netns.GetFromName(nsClient)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close() }()
	if err := netns.Set(ns); err != nil {
		t.Fatal(err)
	}
	r.admin = testadmin.NewWith(testadmin.Contract(t))
	t.Cleanup(r.admin.Close)
	r.admin.Lock()
	r.admin.Endpoint, r.admin.BridgeKey, r.admin.BridgeKEM = "203.0.113.1:51820", bridgeKey, bridgeKEM
	r.admin.Unlock()
	r.admin.Approve()
}

func (r *rig) daemonEnv() []string {
	return []string{
		"LANROAM_STATE_DIR=" + r.state, "LANROAM_SOCKET=" + r.sock, "LANROAM_SERVER=" + r.admin.URL,
		"LANROAM_DNS=resolvconf", "LANROAM_RESOLV_CONF=" + r.resolv,
	}
}

func (r *rig) startDaemon() {
	r.daemon = start(r.t, nsClient, r.daemonEnv(), filepath.Join(builtBinDir, "lanroamd"))
	eventually(r.t, "lanroamd to answer", func() bool { _, err := r.cli("status"); return err == nil })
}

func (r *rig) cli(args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(builtBinDir, "lanroam"), args...)
	cmd.Env = append(os.Environ(), "LANROAM_SOCKET="+r.sock)
	cmd.Stdin = strings.NewReader("y\n") // confirms a device code sign-in
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (r *rig) mustCLI(args ...string) string {
	r.t.Helper()
	out, err := r.cli(args...)
	if err != nil {
		r.t.Fatalf("lanroam %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (r *rig) client(args ...string) (string, error) {
	return try("ip", append([]string{"netns", "exec", nsClient}, args...)...)
}

func (r *rig) ping(addr string) bool {
	_, err := r.client("ping", "-c", "2", "-W", "2", addr)
	return err == nil
}

func (r *rig) linkExists(name string) bool {
	_, err := try("ip", "-n", nsClient, "link", "show", name)
	return err == nil
}

func (r *rig) read(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

// enrol starts lanroamd, joins it to a Network and starts that Network's Bridge.
func (r *rig) enrol() {
	t := r.t
	r.state, r.sock, r.resolv = filepath.Join(r.dir, "state"), filepath.Join(r.dir, "lanroamd.sock"), cmp.Or(r.resolv, filepath.Join(r.dir, "resolv.conf"))
	if err := os.WriteFile(r.resolv, []byte(cmp.Or(r.conf, originalResolv)), 0o644); err != nil {
		t.Fatal(err)
	}

	bridgeData := filepath.Join(r.dir, "bridge")
	_ = os.MkdirAll(bridgeData, 0o700)
	bkey, err := bridge.LoadOrCreateKey(bridgeData)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := bridge.LoadOrCreateKEMKey(bridgeData)
	if err != nil {
		t.Fatal(err)
	}
	kemPub, err := psk.PublicKey(kem)
	if err != nil {
		t.Fatal(err)
	}
	r.adminInClient(bkey.PublicKey().String(), kemPub)
	r.startDaemon()
	r.mustCLI("login", "--name", "e2e-client")

	regs, _, _ := r.admin.Snapshot()
	desired := filepath.Join(r.dir, "desired.json")
	// Admin relays the ciphertext the Client submitted; without the matching preshared key no handshake can succeed
	r.admin.Lock()
	ct := r.admin.PSKCiphertext
	r.admin.Unlock()
	if ct == "" {
		t.Fatal("the Client did not submit a PSK ciphertext at login")
	}
	b, _ := json.Marshal(map[string]any{"subnet": "100.96.0.0/16", "mtu": 1420, "keepalive": 25,
		"peers": []map[string]string{{"public_key": regs[0], "address": "100.96.0.2", "psk": ct}}})
	if err := os.WriteFile(desired, b, 0o600); err != nil {
		t.Fatal(err)
	}
	start(t, nsBridge, []string{"LANROAM_DATA_DIR=" + bridgeData, "LANROAM_HOST_BRIDGE=br0", "LANROAM_DESIRED_STATE_FILE=" + desired,
		"LANROAM_WG_LISTEN_PORT=51820"}, filepath.Join(builtBinDir, "lanroam-bridge"))
	eventually(t, "the Bridge's vxlan device", func() bool {
		_, err := try("ip", "-n", nsBridge, "link", "show", "vxlan10")
		return err == nil
	})
}

func TestClientAgainstRealBridge(t *testing.T) {
	r := newRig(t)
	r.enrol()

	// an existing local route inside the home LAN, which the tunnel must shadow
	sh(t, "ip", "-n", nsClient, "link", "add", "dummy0", "type", "dummy")
	sh(t, "ip", "-n", nsClient, "addr", "add", "192.168.160.129/25", "dev", "dummy0")
	sh(t, "ip", "-n", nsClient, "link", "set", "dummy0", "up")
	localRoute := sh(t, "ip", "-n", nsClient, "route", "show", "192.168.160.128/25")
	if !strings.Contains(localRoute, "dummy0") {
		t.Fatalf("setup route: %q", localRoute)
	}

	t.Run("up gets a lease, reaches the LAN and routes everything in full mode", func(t *testing.T) {
		out := r.mustCLI("up", "Home")
		if !strings.Contains(out, "full mode") {
			t.Fatal(out)
		}
		addrs := sh(t, "ip", "-n", nsClient, "-4", "addr", "show", "lanroam-vx")
		if !strings.Contains(addrs, "192.168.160.") {
			t.Fatalf("no lease on lanroam-vx: %s", addrs)
		}
		if !r.ping("192.168.160.20") {
			t.Fatal("LAN host unreachable")
		}
		if out, err := try("ip", "netns", "exec", nsBridge, "ping", "-c", "2", "-W", "2", "-I", "100.96.0.1", "100.96.0.2"); err != nil {
			t.Fatalf("the Bridge's latency probe got no reply: %s", out)
		}
		eventually(t, "full mode to route beyond the LAN", func() bool { return r.ping("198.51.100.7") })
		eventually(t, "a SLAAC address on lanroam-vx", func() bool {
			out, _ := try("ip", "-n", nsClient, "-6", "addr", "show", "dev", "lanroam-vx", "scope", "global")
			return strings.Contains(out, "fd00:160:")
		})
		if !r.ping("fd00:160::20") {
			t.Fatal("IPv6 LAN host unreachable")
		}
		eventually(t, "IPv6 to route beyond the LAN in full mode", func() bool { return r.ping("2001:db8:198::7") })
		routes := sh(t, "ip", "-n", nsClient, "route", "show")
		if !hasPin(routes) || !strings.Contains(routes, "0.0.0.0/1 via 192.168.160.1 dev lanroam-vx") {
			t.Fatalf("routes:\n%s", routes)
		}
		if !strings.Contains(sh(t, "ip", "-n", nsClient, "route", "get", "203.0.113.1"), "dev cu0") {
			t.Fatal("Bridge endpoint is not pinned to the physical interface")
		}
		if got := r.read(r.resolv); !strings.Contains(got, "nameserver 192.168.160.1") || !strings.Contains(got, "search home.lan") {
			t.Fatalf("resolv.conf: %q", got)
		}
		if out := sh(t, "ip", "-n", nsClient, "route", "show", "192.168.160.128/25"); strings.Contains(out, "dummy0") {
			t.Fatalf("overlapping local route not shadowed: %q", out)
		}
	})

	t.Run("up on another Network disconnects the current one first", func(t *testing.T) {
		r.admin.SwitchNetwork(testadmin.OtherNetworkID, "Office")
		r.admin.AddToken("lre_e2e", 1)
		r.mustCLI("login", "--token", "lre_e2e", "--name", "e2e-client-2")
		// The Bridge does not know Office's key, so this connect fails after the switch has torn Home down.
		if out, err := r.cli("up", "Office"); err == nil {
			t.Fatalf("up Office unexpectedly worked: %s", out)
		}
		for _, l := range strings.Split(r.mustCLI("networks"), "\n") {
			if strings.HasPrefix(l, "Home") && !strings.Contains(l, "disconnected") {
				t.Fatalf("Home is still connected after switching:\n%s", l)
			}
		}
		r.admin.SwitchNetwork(testadmin.DefaultNetworkID, "Home")
		r.mustCLI("up", "Home")
	})

	t.Run("subnet mode keeps only the LAN in the tunnel", func(t *testing.T) {
		r.mustCLI("set", "mode", "Home", "subnet")
		if !r.ping("192.168.160.20") {
			t.Fatal("LAN host unreachable in subnet mode")
		}
		if r.ping("198.51.100.7") {
			t.Fatal("subnet mode still routes beyond the LAN")
		}
		eventually(t, "the IPv6 LAN host in subnet mode", func() bool { return r.ping("fd00:160::20") })
		if r.ping("2001:db8:198::7") {
			t.Fatal("subnet mode still routes IPv6 beyond the LAN")
		}
		if out := sh(t, "ip", "-n", nsClient, "-6", "route", "show", "default", "dev", "lanroam-vx"); out != "" {
			t.Fatalf("subnet mode took an IPv6 default route:\n%s", out)
		}
		if got := r.read(r.resolv); got != originalResolv {
			t.Fatalf("subnet mode changed resolv.conf: %q", got)
		}
	})

	t.Run("subnet mode sends a listed IPv6 prefix via the advertised LAN router and adds no default", func(t *testing.T) {
		r.mustCLI("set", "mode", "Home", "subnet", "--routes", "2001:db8:198::/48")
		eventually(t, "the listed IPv6 prefix", func() bool { return r.ping("2001:db8:198::7") })
		if out := sh(t, "ip", "-n", nsClient, "-6", "route", "show", "default", "dev", "lanroam-vx"); out != "" {
			t.Fatalf("subnet mode took an IPv6 default route:\n%s", out)
		}
		if out := r.mustCLI("status"); !strings.Contains(out, "2001:db8:198::/48 via fe80::") {
			t.Fatalf("IPv6 route not in status:\n%s", out)
		}
	})

	t.Run("down removes everything", func(t *testing.T) {
		r.mustCLI("set", "mode", "Home", "full")
		r.mustCLI("down")
		r.assertClean(localRoute)
	})

	t.Run("a crashed daemon is cleaned up and reconnects on restart", func(t *testing.T) {
		r.mustCLI("up", "Home")
		if !r.ping("192.168.160.20") {
			t.Fatal("LAN host unreachable")
		}
		r.daemon.kill()
		if !r.linkExists("lanroam-vx") {
			t.Fatal("expected the tunnel to outlive the crash")
		}
		if r.ping(localIPv6Host) {
			t.Fatal("expected the IPv6 block to outlive the crash")
		}
		r.startDaemon()
		eventually(t, "the Network to reconnect", func() bool {
			out, _ := r.cli("status")
			return strings.Contains(out, " connected ") && r.ping("192.168.160.20")
		})
		r.mustCLI("down")
		r.assertClean(localRoute)
		r.daemon.kill()
		r.startDaemon()
		r.assertClean(localRoute)
		if out := r.mustCLI("status"); strings.Contains(out, " connected ") {
			t.Fatalf("reconnected after an explicit down: %s", out)
		}
	})

	t.Run("an IPv6 endpoint is pinned and carries the tunnel", func(t *testing.T) {
		setEndpoint := func(ep string) { r.admin.Lock(); r.admin.Endpoint = ep; r.admin.Unlock() }
		defer setEndpoint("203.0.113.1:51820")
		setEndpoint("[2001:db8:113::1]:51820")
		r.mustCLI("up", "Home")
		if !r.ping("192.168.160.20") {
			t.Fatal("LAN host unreachable over an IPv6 underlay")
		}
		if out := sh(t, "ip", "-n", nsClient, "-6", "route", "get", "2001:db8:113::1"); !strings.Contains(out, "dev cu0") {
			t.Fatalf("IPv6 endpoint is not pinned to the physical interface:\n%s", out)
		}
		r.mustCLI("down")
		for _, l := range strings.Split(sh(t, "ip", "-n", nsClient, "-6", "route", "show"), "\n") {
			if strings.HasPrefix(l, "2001:db8:113::1 ") {
				t.Fatalf("IPv6 endpoint pin left behind: %s", l)
			}
		}
	})

	t.Run("the endpoint is re-pinned when the underlay changes", func(t *testing.T) {
		r.mustCLI("up", "Home")
		if !r.ping("192.168.160.20") {
			t.Fatal("LAN host unreachable")
		}
		sh(t, "ip", "-n", nsClient, "link", "set", "cu0", "down")
		sh(t, "ip", "-n", nsClient, "route", "add", "default", "via", "203.0.114.1", "dev", "cu1")
		eventually(t, "the endpoint pin to follow the new path", func() bool {
			out, _ := try("ip", "-n", nsClient, "route", "get", "203.0.113.1")
			return strings.Contains(out, "dev cu1")
		})
		eventually(t, "the LAN to answer over the new path", func() bool { return r.ping("192.168.160.20") })
		r.mustCLI("down")
		if out := sh(t, "ip", "-n", nsClient, "route", "show"); hasPin(out) {
			t.Fatalf("endpoint pin left behind:\n%s", out)
		}
		sh(t, "ip", "-n", nsClient, "route", "del", "default", "via", "203.0.114.1")
		sh(t, "ip", "-n", nsClient, "link", "set", "cu0", "up")
		sh(t, "ip", "-n", nsClient, "route", "add", "default", "via", "203.0.113.1")
		sh(t, "ip", "-n", nsClient, "addr", "replace", "2001:db8:113::2/64", "dev", "cu0", "nodad")
		sh(t, "ip", "-n", nsClient, "-6", "route", "replace", "default", "via", "2001:db8:113::1", "metric", "100")
	})

	t.Run("a route added while connected leaves the tunnel in charge", func(t *testing.T) {
		r.mustCLI("up", "Home")
		sh(t, "ip", "-n", nsClient, "route", "add", "192.168.160.0/27", "dev", "cu0")
		eventually(t, "home traffic to return to the tunnel", func() bool {
			return strings.Contains(sh(t, "ip", "-n", nsClient, "route", "get", "192.168.160.20"), "dev lanroam-vx")
		})
		if out := r.mustCLI("status"); !strings.Contains(out, " connected ") || !r.ping("192.168.160.20") {
			t.Fatalf("not connected after the check:\n%s", out)
		}
		r.mustCLI("down")
		if out := sh(t, "ip", "-n", nsClient, "route", "show", "192.168.160.0/27"); !strings.Contains(out, "dev cu0") {
			t.Fatalf("removed route not restored: %q", out)
		}
		sh(t, "ip", "-n", nsClient, "route", "del", "192.168.160.0/27", "dev", "cu0")
		r.assertClean(localRoute)
	})

	// Shadowed routes whose gateway and source address are gone by the time they would be restored.
	changeNetwork := func(t *testing.T) (clean func()) {
		t.Helper()
		sh(t, "ip", "-n", nsClient, "addr", "add", "203.0.115.2/24", "dev", "cu1")
		sh(t, "ip", "-n", nsClient, "route", "add", "192.168.160.64/27", "via", "203.0.115.1", "dev", "cu1")
		sh(t, "ip", "-n", nsClient, "route", "add", "192.168.160.96/27", "dev", "cu1", "src", "203.0.115.2")
		r.mustCLI("up", "Home")
		if out := sh(t, "ip", "-n", nsClient, "route", "show", "dev", "cu1"); strings.Contains(out, "192.168.160.") {
			t.Fatalf("setup: routes not shadowed:\n%s", out)
		}
		sh(t, "ip", "-n", nsClient, "addr", "del", "203.0.115.2/24", "dev", "cu1")
		return func() {
			t.Helper()
			if out := sh(t, "ip", "-n", nsClient, "route", "show", "dev", "cu1"); strings.Contains(out, "192.168.160.") {
				t.Fatalf("a route of the old network came back:\n%s", out)
			}
			r.assertClean(localRoute)
		}
	}

	t.Run("down finishes after the network changes", func(t *testing.T) {
		clean := changeNetwork(t)
		r.mustCLI("down")
		clean()
	})

	t.Run("a restart finishes after the network changes", func(t *testing.T) {
		clean := changeNetwork(t)
		r.daemon.kill()
		r.startDaemon()
		eventually(t, "the Network to reconnect", func() bool {
			out, _ := r.cli("status")
			return strings.Contains(out, " connected ") && r.ping("192.168.160.20")
		})
		r.mustCLI("down")
		clean()
	})

	t.Run("logout of a connected Network tears it down", func(t *testing.T) {
		r.mustCLI("up", "Home")
		r.mustCLI("logout", "Home")
		r.assertClean(localRoute)
	})
}

func (r *rig) assertClean(localRoute string) {
	t := r.t
	t.Helper()
	for _, l := range []string{"lanroam-vx", "lanroam0"} {
		if r.linkExists(l) {
			t.Fatalf("%s still exists", l)
		}
	}
	if got := r.read(r.resolv); got != originalResolv {
		t.Fatalf("resolv.conf not restored: %q", got)
	}
	if got := sh(t, "ip", "-n", nsClient, "route", "show", "192.168.160.128/25"); got != localRoute {
		t.Fatalf("shadowed route not restored:\nwas  %q\nnow  %q", localRoute, got)
	}
	if out := sh(t, "ip", "-n", nsClient, "route", "show"); hasPin(out) {
		t.Fatalf("endpoint pin left behind:\n%s", out)
	}
	if !r.ping(localIPv6Host) {
		t.Fatal("local IPv6 is still blocked")
	}
}

// hasPin reports a host route to the Bridge endpoint, as opposed to the default route that merely names it as gateway.
func hasPin(routes string) bool {
	for _, l := range strings.Split(routes, "\n") {
		if strings.HasPrefix(l, "203.0.113.1 ") {
			return true
		}
	}
	return false
}
