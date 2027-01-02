package macos_test

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/macos"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

const getpacket = `op = BOOTREPLY
yiaddr = 192.168.161.50
options:
dhcp_message_type (uint8): ACK 0x5
subnet_mask (ip): 255.255.252.0
router (ip_mult): {192.168.160.1}
domain_name_server (ip_mult): {192.168.160.1, 1.1.1.1}
domain_name (string): home.lan
end (none):
`

const defaultRoutes = "Internet:\nDestination Gateway Flags Netif Expire\ndefault 172.20.10.1 UGScg en0\n172.20.10/28 link#15 UCS en0\n"

const localInterfaces = `lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet6 fe80::1c2b:3a4d:5e6f:7081%en0 prefixlen 64 secured scopeid 0xf
	inet 172.20.10.2 netmask 0xfffffff0 broadcast 172.20.10.15
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
	inet 10.8.0.2 --> 10.8.0.1 netmask 0xffffff00
feth100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1370
	inet 192.168.161.50 netmask 0xfffffc00 broadcast 192.168.163.255
`

// system fakes the macOS tools: it records commands and keeps a routing table so route add/delete show up in netstat.
type system struct {
	mu            sync.Mutex
	cmds          []string
	stdin         map[string]string
	base          string   // routes the Mac had before we connected
	base6         string   // the same for IPv6
	scoped        []string // routes only a socket bound to that interface uses
	arp           string   // what `arp -an -i feth100` prints
	readds        string   // a route the system puts back each time we delete it
	table         []string // "dest gateway|link iface" added since
	lease         string
	ifconfig      string
	ifaces        string // what `ifconfig -l` lists
	all           string // what `ifconfig -a` prints
	offer         string // the visited network's DHCP reply
	mac           string // feth100's hardware address
	dhcpMAC       string // the one macOS DHCP uses: fixed when the pair is joined
	ndpR          string
	ndpP          string
	fail          map[string]string // command prefix -> error output
	refuse        map[string]string // command prefix -> route error, printed with exit status 0
	vanish        string            // a route that goes away just before we delete it
	get6          string            // what `route get -inet6` says, when set
	dns           string            // what `scutil --dns` prints
	dynamicStore  map[string]string
	scutilKeysSet int
	onDHCPRequest func()
	onAutomaticV6 func()
}

func newSystem() *system {
	return &system{stdin: map[string]string{}, dynamicStore: map[string]string{}, lease: getpacket, base: defaultRoutes, all: localInterfaces, fail: map[string]string{}, refuse: map[string]string{}}
}

func (s *system) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := strings.Join(append([]string{name}, args...), " ")
	s.cmds = append(s.cmds, cmd)
	if stdin != "" {
		s.stdin[cmd] = stdin
	}
	for prefix, out := range s.fail {
		if strings.HasPrefix(cmd, prefix) {
			return out, errors.New("exit status 1")
		}
	}
	for prefix, why := range s.refuse {
		if strings.HasPrefix(cmd, prefix) {
			return routeError(why), nil
		}
	}
	switch {
	case cmd == "/usr/sbin/scutil" && strings.HasPrefix(stdin, "show "):
		if s.dynamicStore[strings.TrimSpace(strings.TrimPrefix(stdin, "show "))] == "" {
			return "  No such key\n", nil
		}
		return "<dictionary> {\n}\n", nil
	case cmd == "/usr/sbin/scutil --dns":
		return s.dns, nil
	case cmd == "/usr/sbin/scutil":
		s.updateStore(stdin)
	case cmd == "/usr/sbin/ipconfig set feth100 DHCP" && s.onDHCPRequest != nil:
		s.onDHCPRequest()
	case cmd == "/usr/sbin/ipconfig set feth100 AUTOMATIC-V6" && s.onAutomaticV6 != nil:
		s.onAutomaticV6()
	case cmd == "/usr/sbin/ipconfig getpacket en0":
		return s.offer, nil
	case strings.HasPrefix(cmd, "/usr/sbin/ipconfig getpacket"):
		// Replies go to the address DHCP asked with, and the interface only accepts its own.
		if s.lease == "" || s.dhcpMAC != s.mac {
			return "", errors.New("exit status 1")
		}
		return s.lease, nil
	case cmd == "/usr/sbin/netstat -rn -f inet6":
		out := s.base6
		for _, r := range s.table {
			if c := strings.Fields(r); c[0] == "v6" {
				_, zone, _ := strings.Cut(c[2], "%")
				out += c[1] + " " + c[2] + " UGSc " + zone + "\n"
			}
		}
		return out, nil
	case strings.HasPrefix(cmd, "/usr/sbin/netstat"):
		var b strings.Builder
		base := s.base
		if s.primary() {
			base = strings.ReplaceAll(base, " UGScg ", " UGScIg ")
		}
		b.WriteString(base)
		for _, r := range s.table {
			b.WriteString(r + "\n")
		}
		return b.String(), nil
	case strings.HasPrefix(cmd, "/sbin/ifconfig feth100") && len(args) == 1:
		return s.ifconfig, nil
	case strings.HasPrefix(cmd, "/sbin/ifconfig feth100 lladdr "):
		s.mac = args[2]
	case cmd == "/sbin/ifconfig feth100 peer feth101":
		s.dhcpMAC = s.mac
	case cmd == "/sbin/ifconfig -a":
		return s.all, nil
	case cmd == "/sbin/ifconfig -l":
		return s.ifaces, nil
	case cmd == "/usr/sbin/ndp -rn":
		return s.ndpR, nil
	case cmd == "/usr/sbin/ndp -pn":
		return s.ndpP, nil
	case strings.HasPrefix(cmd, "/usr/sbin/arp -an -i feth100"):
		return s.arp, nil
	case strings.HasPrefix(cmd, "/sbin/route -n add -net ") && slices.Contains(args, "-ifscope"):
		s.scoped = append(s.scoped, strings.Join(args[3:], " "))
	case strings.HasPrefix(cmd, "/sbin/route -n delete -net ") && slices.Contains(args, "-ifscope"):
		i := slices.Index(s.scoped, strings.Join(args[3:], " "))
		if i < 0 {
			return routeError("not in table"), nil
		}
		s.scoped = slices.Delete(s.scoped, i, i+1)
	case strings.HasPrefix(cmd, "/sbin/route -n add -net "), strings.HasPrefix(cmd, "/sbin/route -n add -host "):
		if args[3] == args[4]+"/32" {
			return routeError("Can't assign requested address"), nil
		}
		if s.find(args[3], args[2] == "-host") {
			return routeError("File exists"), nil
		}
		flags, via := "S", args[4]
		if args[2] == "-host" {
			flags = "HS"
		}
		if via == "-interface" && strings.HasSuffix(args[3], "/32") && !slices.Contains(args, "-cloning") {
			// Without -cloning macOS makes the Mac's own hardware address the next hop, and nothing answers.
			s.table = append(s.table, args[3]+" "+args[5]+":62.0.0.0.0.1 ULSc "+args[5])
		} else if via == "-interface" {
			s.table = append(s.table, args[3]+" link#9 UC"+flags+" "+args[5])
		} else {
			s.table = append(s.table, args[3]+" "+via+" UG"+flags+" "+s.reaches(netip.MustParseAddr(via)))
		}
	case strings.HasPrefix(cmd, "/sbin/route -n delete -net "), strings.HasPrefix(cmd, "/sbin/route -n delete -host "):
		if args[3] == s.vanish {
			s.remove(args[3], args[2] == "-host")
		}
		if s.readds != "" && isRoute(args[3], args[2] == "-host")(s.readds) {
			return "", nil
		}
		if !s.remove(args[3], args[2] == "-host") {
			return routeError("not in table"), nil
		}
	case strings.HasPrefix(cmd, "/sbin/route -n get -inet6"):
		if s.get6 != "" {
			return s.get6, nil
		}
		for _, r := range s.table {
			if strings.HasPrefix(r, "v6 ") && strings.Contains(r, "%feth100") {
				return "interface: feth100", nil
			}
		}
		return "interface: en0", nil
	case strings.HasPrefix(cmd, "/sbin/route -n add -inet6"):
		s.table = append(s.table, "v6 "+args[3]+" "+args[4])
	case strings.HasPrefix(cmd, "/sbin/route -n delete -inet6"):
		want := "v6 " + args[3] + " " + args[4]
		removed := false
		s.table = slices.DeleteFunc(s.table, func(r string) bool {
			if r == want {
				removed = true
				return true
			}
			return false
		})
		if kept := slices.DeleteFunc(strings.Split(s.base6, "\n"), func(l string) bool { return strings.HasPrefix(l, args[3]+" ") }); len(kept) <= strings.Count(s.base6, "\n") {
			s.base6, removed = strings.Join(kept, "\n"), true
		}
		if !removed {
			return routeError("not in table"), nil
		}
	case strings.HasPrefix(cmd, "/sbin/ifconfig ") && args[len(args)-1] == "destroy":
		if strings.Contains(cmd, "gone") {
			return "ifconfig: interface gone does not exist", errors.New("exit status 1")
		}
	}
	return "", nil
}

func (s *system) updateStore(script string) {
	var dict strings.Builder
	for line := range strings.Lines(script) {
		verb, key, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch verb {
		case "d.init":
			dict.Reset()
		case "d.add":
			dict.WriteString(key + "\n")
		case "set":
			s.dynamicStore[key] = dict.String()
			s.scutilKeysSet++
		case "remove":
			delete(s.dynamicStore, key)
		}
	}
}

// routeError is what macOS route prints when the kernel refuses a change. It still exits 0.
func routeError(why string) string {
	return "route: writing to routing socket: " + why + "\nadd net 192.0.2.0: gateway 192.0.2.1: " + why + "\n"
}

// isRoute matches a netstat line. As in macOS, a host route and a /32 network are different routes.
func isRoute(dest string, host bool) func(string) bool {
	if !strings.Contains(dest, "/") {
		dest += "/32"
	}
	return func(line string) bool {
		rs := macos.ParseRoutes(line)
		return len(rs) == 1 && rs[0].Dest == netip.MustParsePrefix(dest) && strings.Contains(strings.Fields(line)[2], "H") == host
	}
}

// reaches is the interface macOS picks for a gateway: the closest on-link route to it, when the route is added.
func (s *system) reaches(gw netip.Addr) string {
	iface, bits := "en0", -1
	for _, r := range macos.ParseRoutes(s.base + "\n" + strings.Join(s.table, "\n")) {
		if !r.Gateway.IsValid() && r.Dest.Contains(gw) && r.Dest.Bits() > bits {
			iface, bits = r.Interface, r.Dest.Bits()
		}
	}
	return iface
}

func (s *system) find(dest string, host bool) bool {
	return slices.ContainsFunc(slices.Concat(s.table, strings.Split(s.base, "\n")), isRoute(dest, host))
}

// remove drops the first route to dest, looking at what we added before what was there.
func (s *system) remove(dest string, host bool) bool {
	if i := slices.IndexFunc(s.table, isRoute(dest, host)); i >= 0 {
		s.table = slices.Delete(s.table, i, i+1)
		return true
	}
	lines := strings.Split(s.base, "\n")
	i := slices.IndexFunc(lines, isRoute(dest, host))
	if i >= 0 {
		s.base = strings.Join(slices.Delete(lines, i, i+1), "\n")
	}
	return i >= 0
}

func (s *system) commands() []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.cmds) }

func (s *system) saw(prefix string) bool {
	return slices.ContainsFunc(s.commands(), func(c string) bool { return strings.HasPrefix(c, prefix) })
}

type fakePlane struct {
	mu         sync.Mutex
	cfg        macos.PlaneConfig
	started    bool
	stopped    int
	reconnects int
	bound      string
	stale      bool
	age        time.Duration
	handshook  bool
	rx, tx     uint64
	rtt        time.Duration
	pingErr    error
	startErr   error
}

func (p *fakePlane) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.started = true
	return p.startErr
}
func (p *fakePlane) Stop() { p.mu.Lock(); defer p.mu.Unlock(); p.stopped++ }
func (p *fakePlane) Reconnect() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reconnects++
	p.stale = false
	return nil
}
func (p *fakePlane) Bind(iface string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bound = iface
	return nil
}
func (p *fakePlane) SourceAddressStale() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.stale }
func (p *fakePlane) HandshakeAge() (time.Duration, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.age, p.handshook
}
func (p *fakePlane) Stats() (uint64, uint64) { p.mu.Lock(); defer p.mu.Unlock(); return p.rx, p.tx }
func (p *fakePlane) Ping(context.Context) (time.Duration, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pingErr != nil {
		return 0, p.pingErr
	}
	return p.rtt, nil
}

type rig struct {
	t     *testing.T
	sys   *system
	pf    *pf
	plane *fakePlane
	b     *macos.Backend
	j     *journal.Journal
	// endpoint overrides the Bridge endpoint in the Profile
	endpoint string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	j, err := journal.Open(filepath.Join(t.TempDir(), "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	r := &rig{t: t, sys: newSystem(), plane: &fakePlane{handshook: true, age: time.Second}, j: j}
	r.pf = newPF(r)
	r.b = &macos.Backend{
		Runner:   r.pf,
		NewPlane: func(cfg macos.PlaneConfig) (macos.Plane, error) { r.plane.cfg = cfg; return r.plane, nil },
		Sleep:    func(context.Context, time.Duration) error { return nil },
		Log:      slog.New(slog.DiscardHandler),
	}
	return r
}

func (r *rig) spec(mode plan.Mode, routes ...string) daemon.Spec {
	var ps []netip.Prefix
	for _, x := range routes {
		ps = append(ps, netip.MustParsePrefix(x))
	}
	endpoint := "203.0.113.9:51820"
	if r.endpoint != "" {
		endpoint = r.endpoint
	}
	dev := state.Device{NetworkID: "n1", PrivateKey: state.Key{1}.String(), PSK: &state.PSK{Current: state.Key{3}.String()}, Profile: state.Profile{
		Endpoint: endpoint, BridgePublicKey: state.Key{2}.String(), DeviceAddress: "100.96.0.2", BridgeAddress: "100.96.0.1", MTU: 1420, Keepalive: 25,
	}}
	conn, err := dev.Connection()
	if err != nil {
		r.t.Fatal(err)
	}
	return daemon.Spec{Network: "n1", MACSeed: "dev-1", Conn: conn, Mode: mode, Routes: ps, Journal: r.j}
}

func (r *rig) connect(mode plan.Mode, routes ...string) daemon.Session {
	r.t.Helper()
	s, err := r.b.Connect(context.Background(), r.spec(mode, routes...))
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) kinds() []string {
	var ks []string
	for _, op := range r.j.Pending() {
		ks = append(ks, op.Kind)
	}
	return ks
}

func (r *rig) undoAll() error {
	return r.j.Replay(func(op journal.Op) error { return r.b.Undo(context.Background(), op) })
}

// inOrder fails unless every want appears in cmds as a prefix match, each after the previous.
func inOrder(t *testing.T, cmds []string, want ...string) {
	t.Helper()
	i := 0
	for _, w := range want {
		for i < len(cmds) && !strings.HasPrefix(cmds[i], w) {
			i++
		}
		if i == len(cmds) {
			t.Fatalf("missing or out of order: %q\ncommands:\n%s", w, strings.Join(cmds, "\n"))
		}
		i++
	}
}

func TestConnectFullMode(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	cmds := r.sys.commands()
	inOrder(t, cmds,
		"/sbin/ifconfig feth100 create", "/sbin/ifconfig feth101 create",
		"/sbin/ifconfig feth100 lladdr ",
		"/sbin/ifconfig feth100 peer feth101",
		"/usr/sbin/ipconfig set feth100 DHCP",
		"/usr/sbin/ipconfig getpacket feth100",
		"/sbin/route -n add -net 203.0.113.9/32 172.20.10.1",
		"/sbin/route -n add -net 192.168.160.0/22 -interface feth100",
		"/sbin/route -n add -net 0.0.0.0/1 192.168.160.1",
		"/sbin/route -n add -net 128.0.0.0/1 192.168.160.1",
		"/usr/sbin/scutil",
	)
	if !r.plane.started || r.plane.cfg.FrameInterface != "feth101" || r.plane.cfg.Endpoint != netip.MustParseAddrPort("203.0.113.9:51820") ||
		r.plane.cfg.Local != netip.MustParseAddr("100.96.0.2") || r.plane.cfg.Remote != netip.MustParseAddr("100.96.0.1") ||
		r.plane.cfg.PrivateKey != (state.Key{1}).String() || r.plane.cfg.PeerPublicKey != (state.Key{2}).String() || r.plane.cfg.Keepalive != 25 ||
		r.plane.cfg.MAC.String() != vxlan.MAC("dev-1").String() {
		t.Fatalf("plane %+v started=%v", r.plane.cfg, r.plane.started)
	}
	if !slices.ContainsFunc(cmds, func(c string) bool {
		return strings.HasPrefix(c, "/sbin/ifconfig feth100 lladdr ") && strings.Contains(c, " mtu 1370 up")
	}) {
		t.Errorf("feth MTU should be the WireGuard MTU less the VXLAN overhead:\n%s", strings.Join(cmds, "\n"))
	}
	script := r.sys.dynamicStore["State:/Network/Service/lanroam/DNS"]
	if !strings.Contains(script, "ServerAddresses * 192.168.160.1 1.1.1.1") || !strings.Contains(script, `SupplementalMatchDomains * ""`) {
		t.Errorf("scutil script:\n%s", script)
	}
	h := s.Health(context.Background())
	if h.State != daemon.SessionConnected || h.Lease != "192.168.161.50" {
		t.Errorf("health %+v", h)
	}
	var got []string
	for _, ro := range h.Routes {
		got = append(got, ro.Dest.String())
	}
	if want := []string{"203.0.113.9/32", "192.168.160.0/22", "0.0.0.0/1", "128.0.0.0/1"}; !slices.Equal(got, want) {
		t.Errorf("routes %v, want %v", got, want)
	}
}

func TestHomeDHCPSeesTheDevicesHardwareAddress(t *testing.T) {
	r := newRig(t)
	spec := r.spec(plan.Subnet)
	s, err := r.b.Connect(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if want := vxlan.MAC(spec.MACSeed).String(); r.sys.dhcpMAC != want {
		t.Errorf("DHCP asked as %q, want %s", r.sys.dhcpMAC, want)
	}
}

func TestConnectReportsItsSteps(t *testing.T) {
	r := newRig(t)
	var steps []string
	spec := r.spec(plan.Full)
	spec.Progress = func(s string) { steps = append(steps, s) }
	if _, err := r.b.Connect(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	want := []string{"starting the tunnel", "waiting for the WireGuard handshake", "getting an address from the home LAN", "setting up routes and DNS", "waiting for IPv6"}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps %q", steps)
	}
}

func TestConnectSubnetMode(t *testing.T) {
	r := newRig(t)
	r.connect(plan.Subnet, "10.20.0.0/16")
	if strings.Contains(strings.Join(r.sys.commands(), "\n"), "0.0.0.0/1") {
		t.Error("subnet mode took the default route")
	}
	inOrder(t, r.sys.commands(), "/sbin/route -n add -net 192.168.160.0/22 -interface feth100", "/sbin/route -n add -net 10.20.0.0/16 192.168.160.1")
	if script := r.sys.stdin["/usr/sbin/scutil"]; !strings.Contains(script, "SupplementalMatchDomains * home.lan") {
		t.Errorf("scutil script:\n%s", script)
	}
}

func TestUndoRestoresEverythingAndIsIdempotent(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	s.Close()
	if r.plane.stopped != 1 {
		t.Fatalf("plane stopped %d times", r.plane.stopped)
	}
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if len(r.j.Pending()) != 0 {
		t.Fatalf("pending %v", r.j.Pending())
	}
	cmds := r.sys.commands()
	undo := cmds[slices.IndexFunc(cmds, func(c string) bool { return strings.HasPrefix(c, "/usr/sbin/scutil") })+1:]
	inOrder(t, undo,
		"/usr/sbin/scutil",
		"/sbin/route -n delete -net 128.0.0.0/1 192.168.160.1",
		"/sbin/route -n delete -net 0.0.0.0/1 192.168.160.1",
		"/sbin/route -n delete -net 192.168.160.0/22 -interface feth100",
		"/sbin/route -n delete -net 203.0.113.9/32 172.20.10.1",
		"/usr/sbin/ipconfig set feth100 NONE",
		"/sbin/ifconfig feth101 destroy", "/sbin/ifconfig feth100 destroy",
	)
	if got := r.sys.stdin["/usr/sbin/scutil"]; got != "remove State:/Network/Service/lanroam/DNS\n" {
		t.Errorf("DNS not removed: %q", got)
	}
	// Replaying ops that already took effect, as after a crash mid-teardown, must not fail.
	for _, op := range []journal.Op{
		{Kind: "route", Args: map[string]string{"dest": "10.0.0.0/8", "gateway": "192.168.160.1"}},
		{Kind: "feth", Args: map[string]string{"name": "gone"}},
	} {
		if err := r.b.Undo(context.Background(), op); err != nil {
			t.Errorf("%s: %v", op.Kind, err)
		}
	}
}

func TestUndoTreatsAGoneInterfaceAsDone(t *testing.T) {
	for name, tc := range map[string]struct {
		cmd, out string
		op       journal.Op
	}{
		"route on destroyed feth": {"/sbin/route -n delete -net 192.168.160.0/22 -interface feth100", "route: bad address: feth100",
			journal.Op{Kind: "route", Args: map[string]string{"dest": "192.168.160.0/22", "interface": "feth100"}}},
		"route6 on destroyed feth": {"/sbin/route -n delete -inet6 ::/1 fe80::1%feth100", "route: bad address: fe80::1%feth100",
			journal.Op{Kind: "route6", Args: map[string]string{"dest": "::/1", "gateway": "fe80::1%feth100"}}},
		"dhcp on destroyed feth": {"/usr/sbin/ipconfig set feth100 NONE", "ipconfig_set feth100 NONE failed: interface doesn't exist",
			journal.Op{Kind: "dhcp", Args: map[string]string{"interface": "feth100"}}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.sys.fail[tc.cmd] = tc.out
			if err := r.b.Undo(context.Background(), tc.op); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUndoSurfacesRealFailures(t *testing.T) {
	r := newRig(t)
	r.sys.fail["/sbin/ifconfig"] = "ifconfig: permission denied"
	err := r.b.Undo(context.Background(), journal.Op{Kind: "feth", Args: map[string]string{"name": "feth100"}})
	if err == nil {
		t.Fatal("permission error swallowed")
	}
	r.sys.fail["/sbin/route"] = "route: permission denied"
	if err := r.b.Undo(context.Background(), journal.Op{Kind: "route", Args: map[string]string{"dest": "10.0.0.0/8", "interface": "feth100"}}); err == nil {
		t.Fatal("route permission error swallowed")
	}
	if err := r.b.Undo(context.Background(), journal.Op{Kind: "mystery"}); err == nil {
		t.Fatal("unknown op accepted")
	}
}

func TestConnectFailsWithoutHandshake(t *testing.T) {
	r := newRig(t)
	r.plane.handshook = false
	if _, err := r.b.Connect(context.Background(), r.spec(plan.Full)); err == nil || !strings.Contains(err.Error(), "handshake") {
		t.Fatalf("err %v", err)
	}
	if r.plane.stopped != 1 {
		t.Error("plane left running")
	}
	if r.sys.saw("/usr/sbin/ipconfig set feth100 DHCP") {
		t.Error("DHCP started without a tunnel")
	}
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if !r.sys.saw("/sbin/ifconfig feth100 destroy") {
		t.Error("feth not destroyed")
	}
}

func TestConnectFailsWithoutLease(t *testing.T) {
	r := newRig(t)
	r.sys.lease = ""
	if _, err := r.b.Connect(context.Background(), r.spec(plan.Full)); err == nil || !strings.Contains(err.Error(), "DHCP") {
		t.Fatalf("err %v", err)
	}
	if r.plane.stopped != 1 {
		t.Error("plane left running")
	}
	if !slices.Contains(r.kinds(), "dhcp") {
		t.Errorf("DHCP not journalled: %v", r.kinds())
	}
}

func TestConnectFullModeWithoutPhysicalGateway(t *testing.T) {
	r := newRig(t)
	r.sys.base = "Internet:\n"
	if _, err := r.b.Connect(context.Background(), r.spec(plan.Full)); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Fatalf("err %v", err)
	}
}

func TestConnectedSubnetRouteAlreadyAddedByKernel(t *testing.T) {
	r := newRig(t)
	r.sys.base += "192.168.160/22 link#20 UCS feth100\n"
	r.connect(plan.Subnet)
}

func TestConflictingRouteIsAnErrorAndSurvivesUndo(t *testing.T) {
	r := newRig(t)
	r.sys.base += "10.20/16 172.20.10.1 UGSc en0\n"
	if _, err := r.b.Connect(context.Background(), r.spec(plan.Subnet, "10.20.0.0/16")); err == nil || !strings.Contains(err.Error(), "10.20.0.0/16") {
		t.Fatalf("conflicting route: err %v", err)
	}
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if !r.sys.find("10.20.0.0/16", false) {
		t.Error("undo removed the other network's route")
	}
}

func TestConnectRefusesAnInterfaceItDidNotCreate(t *testing.T) {
	r := newRig(t)
	r.sys.ifaces = "lo0 en0 feth100"
	if _, err := r.b.Connect(context.Background(), r.spec(plan.Full)); err == nil || !strings.Contains(err.Error(), "feth100") {
		t.Fatalf("err %v", err)
	}
	if r.sys.saw("/sbin/ifconfig feth100 destroy") {
		t.Error("destroyed an interface it did not create")
	}
}

func TestUndoRejectsMalformedOps(t *testing.T) {
	r := newRig(t)
	for _, op := range []journal.Op{
		{Kind: "route", Args: map[string]string{"dest": "nonsense", "gateway": "10.0.0.1"}},
		{Kind: "route", Args: map[string]string{"dest": "10.0.0.0/8", "gateway": "nonsense"}},
		{Kind: "feth"},
	} {
		if err := r.b.Undo(context.Background(), op); err == nil {
			t.Errorf("accepted %+v", op)
		}
	}
}

func TestSubnetModeDoesNotSendAPublicSuffixHome(t *testing.T) {
	for domain, sent := range map[string]bool{"com": false, "co.uk": false, "home.lan": true} {
		r := newRig(t)
		r.sys.lease = strings.Replace(getpacket, "domain_name (string): home.lan", "domain_name (string): "+domain, 1)
		h := r.connect(plan.Subnet).Health(context.Background())
		if got := slices.Contains(r.sys.cmds, "/usr/sbin/scutil"); got != sent || (h.RefusedDomain == domain) == sent {
			t.Errorf("%s: DNS set %v, refused %q", domain, got, h.RefusedDomain)
		}
	}
}

func TestAHomeDomainFixedDuringASessionIsTakenUp(t *testing.T) {
	r := newRig(t)
	r.sys.lease = strings.Replace(getpacket, "domain_name (string): home.lan", "domain_name (string): com", 1)
	s := r.connect(plan.Subnet)
	r.sys.lease = getpacket
	for range 2 {
		if h := s.Health(t.Context()); h.RefusedDomain != "" {
			t.Fatalf("refused %q", h.RefusedDomain)
		}
	}
	n := 0
	for _, c := range r.sys.commands() {
		if c == "/usr/sbin/scutil" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("DNS set %d times", n)
	}
}

func TestARenewedLeaseChangesTheHomeDNSServerAndDomain(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		r := newRig(t)
		s := r.connect(mode)
		store := func() string { return r.sys.dynamicStore["State:/Network/Service/lanroam/DNS"] }
		journalled := len(r.j.Pending())
		s.Health(t.Context())
		before := r.sys.scutilKeysSet

		r.sys.lease = strings.NewReplacer("{192.168.160.1, 1.1.1.1}", "{192.168.160.2}", "domain_name (string): home.lan", "domain_name (string): new.lan").Replace(getpacket)
		for range 2 {
			if h := s.Health(t.Context()); h.State != daemon.SessionConnected {
				t.Fatalf("%s: %+v", mode, h)
			}
		}
		if got := store(); !strings.Contains(got, "ServerAddresses * 192.168.160.2\n") || !strings.Contains(got, "new.lan") || strings.Contains(got, "home.lan") {
			t.Errorf("%s: DNS after the renewal:\n%s", mode, got)
		}
		if n := r.sys.scutilKeysSet - before; n != 1 {
			t.Errorf("%s: DNS set %d times for one change", mode, n)
		}

		r.sys.lease = strings.Replace(getpacket, "domain_name_server (ip_mult): {192.168.160.1, 1.1.1.1}\n", "", 1)
		s.Health(t.Context())
		if got := store(); !strings.Contains(got, "192.168.160.2") {
			t.Errorf("%s: a lease without DNS dropped what there was:\n%s", mode, got)
		}
		if n := len(r.j.Pending()); n != journalled {
			t.Errorf("%s: %d journal entries, want the %d from connecting", mode, n, journalled)
		}
		s.Close()
	}
}

func TestLocalDNSIsReportedUntilTheHomeGivesAServer(t *testing.T) {
	ctx := context.Background()
	noDNS := strings.Replace(getpacket, "domain_name_server (ip_mult): {192.168.160.1, 1.1.1.1}\n", "", 1)
	r := newRig(t)
	r.sys.lease = noDNS
	s := r.connect(plan.Full)
	if h := s.Health(ctx); !h.LocalDNS {
		t.Fatalf("local DNS not reported: %+v", h)
	}
	r.sys.lease = getpacket
	if h := s.Health(ctx); h.LocalDNS || !slices.Contains(r.sys.cmds, "/usr/sbin/scutil") {
		t.Fatalf("local %v after a DNS server arrived, commands %v", h.LocalDNS, r.sys.cmds)
	}
	s.Close()

	r = newRig(t)
	r.sys.lease = noDNS
	if h := r.connect(plan.Subnet).Health(ctx); h.LocalDNS {
		t.Error("subnet mode reported local DNS")
	}
}

func TestHealth(t *testing.T) {
	ctx := context.Background()
	t.Run("stats and stale handshake", func(t *testing.T) {
		r := newRig(t)
		s := r.connect(plan.Full)
		r.plane.rx, r.plane.tx, r.plane.rtt = 10, 20, 12*time.Millisecond
		if h := s.Health(ctx); h.State != daemon.SessionConnected || h.RxBytes != 10 || h.TxBytes != 20 || h.Latency == nil || *h.Latency != 12*time.Millisecond {
			t.Fatalf("%+v", h)
		}
		r.plane.pingErr = context.DeadlineExceeded
		if h := s.Health(ctx); h.State != daemon.SessionConnected || h.Latency != nil {
			t.Fatalf("expected nil latency on ping error: %+v", h)
		}
		r.plane.pingErr = nil
		r.plane.age = 181 * time.Second
		if h := s.Health(ctx); h.State != daemon.SessionUnderlayDown || h.Latency != nil {
			t.Fatalf("%+v", h)
		}
		r.plane.age = time.Second
		if h := s.Health(ctx); h.State != daemon.SessionConnected || h.Latency == nil || *h.Latency != 12*time.Millisecond {
			t.Fatalf("did not recover: %+v", h)
		}
	})
	t.Run("lost route", func(t *testing.T) {
		r := newRig(t)
		s := r.connect(plan.Full)
		r.sys.table = slices.DeleteFunc(r.sys.table, func(x string) bool { return strings.HasPrefix(x, "0.0.0.0/1 ") })
		if h := s.Health(ctx); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "0.0.0.0/1") {
			t.Fatalf("%+v", h)
		}
	})
	t.Run("lost lease", func(t *testing.T) {
		r := newRig(t)
		s := r.connect(plan.Full)
		r.sys.lease = strings.Replace(getpacket, "192.168.161.50", "192.168.161.77", 1)
		if h := s.Health(ctx); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "192.168.161.50 to 192.168.161.77") {
			t.Fatalf("%+v", h)
		}
		r.sys.lease = ""
		if h := s.Health(ctx); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "no DHCP lease") {
			t.Fatalf("%+v", h)
		}
	})
	t.Run("source address changed", func(t *testing.T) {
		r := newRig(t)
		s := r.connect(plan.Full)
		r.plane.stale = true
		s.Health(ctx)
		if r.plane.reconnects != 1 {
			t.Fatalf("reconnects %d", r.plane.reconnects)
		}
	})
	t.Run("physical gateway moves", func(t *testing.T) {
		r := newRig(t)
		s := r.connect(plan.Full)
		r.sys.mu.Lock()
		r.sys.cmds = nil
		r.sys.mu.Unlock()
		r.sys.base = strings.Replace(defaultRoutes, "172.20.10.1", "10.0.0.1", 1)
		if h := s.Health(ctx); h.State != daemon.SessionConnected {
			t.Fatalf("%+v", h)
		}
		inOrder(t, r.sys.commands(), "/sbin/route -n delete -net 203.0.113.9/32 172.20.10.1", "/sbin/route -n add -net 203.0.113.9/32 ")
	})
	t.Run("lost lease behind a stale handshake", func(t *testing.T) {
		r := newRig(t)
		s := r.connect(plan.Full)
		r.sys.lease, r.plane.age = "", 181*time.Second
		if h := s.Health(ctx); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "no DHCP lease") {
			t.Fatalf("%+v", h)
		}
	})
	for name, gateway := range map[string]string{"same gateway": "172.20.10.1", "new gateway": "10.0.0.1"} {
		t.Run("dropped pin, "+name, func(t *testing.T) {
			r := newRig(t)
			s := r.connect(plan.Full)
			r.sys.table = slices.DeleteFunc(r.sys.table, func(x string) bool { return strings.HasPrefix(x, "203.0.113.9") })
			r.sys.base = strings.Replace(defaultRoutes, "172.20.10.1", gateway, 1)
			r.sys.cmds = nil
			if h := s.Health(ctx); h.State != daemon.SessionConnected || !r.sys.saw("/sbin/route -n add -net 203.0.113.9/32 "+gateway) {
				t.Fatalf("%+v\n%s", h, strings.Join(r.sys.commands(), "\n"))
			}
			r.sys.cmds = nil
			if s.Health(ctx); r.sys.saw("/sbin/route -n add") {
				t.Fatal("re-added a pin that is in place")
			}
		})
	}
}

func TestIPv6FullMode(t *testing.T) {
	r := newRig(t)
	r.sys.ifconfig = "\tinet6 2001:db8:1:1000:71:e678:8997:7881 prefixlen 64 autoconf secured\n"
	r.sys.ndpR = "fe80::5a9c:fcff:fe10:2717%feth100 if=feth100, flags=, pref=high, expire=29m\n"
	r.sys.ndpP = "2001:db8:1:1000::/64 if=feth100\nflags=ALO\n  advertised by\n    fe80::5a9c:fcff:fe10:2717%feth100 (reachable)\n"
	s := r.connect(plan.Full)
	inOrder(t, r.sys.commands(),
		"/usr/sbin/ipconfig set feth100 AUTOMATIC-V6",
		"/sbin/route -n add -inet6 ::/1 fe80::5a9c:fcff:fe10:2717%feth100",
		"/sbin/route -n add -inet6 8000::/1 fe80::5a9c:fcff:fe10:2717%feth100",
	)
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected || h.IPv6 != "2001:db8:1:1000:71:e678:8997:7881" {
		t.Fatalf("%+v", h)
	}
	if !slices.Contains(r.kinds(), "route6") {
		t.Errorf("IPv6 routes not journalled: %v", r.kinds())
	}
	h := s.Health(context.Background())
	if v6 := h.Routes[len(h.Routes)-2:]; v6[0].Dest.String() != "::/1" || v6[1].Dest.String() != "8000::/1" || v6[0].Via.Gateway.String() != "fe80::5a9c:fcff:fe10:2717%feth100" {
		t.Errorf("IPv6 routes not reported: %v", h.Routes)
	}
	r.sys.table = slices.DeleteFunc(r.sys.table, func(x string) bool { return strings.HasPrefix(x, "v6 ") })
	if h := s.Health(context.Background()); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "IPv6") {
		t.Fatalf("lost IPv6 routes not noticed: %+v", h)
	}
}

const (
	service4 = "State:/Network/Service/lanroam/IPv4"
	service6 = "State:/Network/Service/lanroam/IPv6"
)

func (s *system) primary() bool {
	return strings.Contains(s.dynamicStore[service4], "OverridePrimary # 1")
}

func (r *rig) wantPrimary(addr6, router6 string) {
	r.t.Helper()
	want4 := "Addresses * 192.168.161.50\nSubnetMasks * 255.255.252.0\nInterfaceName feth100\nRouter 192.168.160.1\nOverridePrimary # 1\n"
	want6 := ""
	if addr6 != "" {
		want6 = "Addresses * " + addr6 + "\nPrefixLength * # 64\nInterfaceName feth100\nRouter " + router6 + "\nOverridePrimary # 1\n"
	}
	if got := r.sys.dynamicStore[service4]; got != want4 {
		r.t.Errorf("IPv4 service:\n%s\nwant\n%s", got, want4)
	}
	if got := r.sys.dynamicStore[service6]; got != want6 {
		r.t.Errorf("IPv6 service:\n%s\nwant\n%s", got, want6)
	}
}

func (r *rig) wantNotPrimary() {
	r.t.Helper()
	if r.sys.dynamicStore[service4] != "" || r.sys.dynamicStore[service6] != "" {
		r.t.Errorf("primary: %v", r.sys.dynamicStore)
	}
}

func TestFullModeMakesTheTunnelPrimary(t *testing.T) {
	ctx := context.Background()
	const addr, router = "2001:db8:1:1000:71:e678:8997:7881", "fe80::5a9c:fcff:fe10:2717"
	connect := func(t *testing.T) (*rig, daemon.Session) {
		r := newRig(t)
		r.sys.ifconfig = v6Addr
		r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
		return r, r.connect(plan.Full)
	}
	t.Run("until undone", func(t *testing.T) {
		r, _ := connect(t)
		r.wantPrimary(addr, router)
		if err := r.undoAll(); err != nil {
			t.Fatal(err)
		}
		r.wantNotPrimary()
	})
	t.Run("written once", func(t *testing.T) {
		r, s := connect(t)
		r.sys.cmds = nil
		if s.Health(ctx); slices.Contains(r.sys.cmds, "/usr/sbin/scutil") {
			t.Error("rewrote an unchanged service")
		}
	})
	t.Run("follows the IPv6 address", func(t *testing.T) {
		r, s := connect(t)
		r.sys.ifconfig = strings.Replace(v6Addr, addr, "2001:db8:1:1000::9", 1)
		s.Health(ctx)
		r.wantPrimary("2001:db8:1:1000::9", router)
	})
	t.Run("follows the IPv6 router", func(t *testing.T) {
		r, s := connect(t)
		r.sys.ndpR, r.sys.ndpP = advertisedBy("fe80::2%feth100")
		s.Health(ctx)
		r.wantPrimary(addr, "fe80::2")
	})
	t.Run("for IPv4 alone once home IPv6 ends", func(t *testing.T) {
		r, s := connect(t)
		r.sys.ndpR, r.sys.ndpP = "", ""
		s.Health(ctx)
		r.wantPrimary("", "")
	})
}

func TestTunnelIsNotPrimaryWhenTheMacNeedsTheLocalNetwork(t *testing.T) {
	connect := func(r *rig, spec daemon.Spec) daemon.Session {
		r.t.Helper()
		s, err := r.b.Connect(context.Background(), spec)
		if err != nil {
			r.t.Fatal(err)
		}
		return s
	}
	t.Run("subnet mode", func(t *testing.T) {
		r := newRig(t)
		r.connect(plan.Subnet)
		r.wantNotPrimary()
	})
	t.Run("home LAN without a DNS server, until it has one", func(t *testing.T) {
		r := newRig(t)
		r.sys.lease = strings.Replace(getpacket, "domain_name_server (ip_mult): {192.168.160.1, 1.1.1.1}\n", "", 1)
		s := r.connect(plan.Full)
		r.wantNotPrimary()
		r.sys.lease = getpacket
		s.Health(context.Background())
		r.wantPrimary("", "")
	})
	t.Run("local IPv6 allowed", func(t *testing.T) {
		r := newRig(t)
		spec := r.spec(plan.Full)
		spec.LocalIPv6 = plan.AllowIPv6
		connect(r, spec)
		r.wantNotPrimary()
	})
	t.Run("once another VPN takes the default route", func(t *testing.T) {
		r := newRig(t)
		s := r.connect(plan.Full)
		r.wantPrimary("", "")
		r.sys.base = "default link#20 UCSg utun4\n" + strings.Replace(defaultRoutes, "UGScg", "UGScIg", 1)
		s.Health(context.Background())
		r.wantNotPrimary()
	})
	t.Run("IPv6 Bridge without a route of its own", func(t *testing.T) {
		r := newRig(t)
		r.endpoint = "[2001:db8:113::1]:51820"
		r.connect(plan.Full)
		r.wantNotPrimary()
	})
}

func TestIPv6EndpointIsPinnedBeforeTheIPv6Default(t *testing.T) {
	r := newRig(t)
	r.endpoint = "[2001:db8:113::1]:51820"
	r.sys.ifconfig = "\tinet6 2001:db8:1:1000:71:e678:8997:7881 prefixlen 64 autoconf secured\n"
	r.sys.ndpR = "fe80::a0ee:1aff:febb:a664%en0 if=en0, flags=OT, pref=medium, expire=2h29m12s\nfe80::5a9c:fcff:fe10:2717%feth100 if=feth100, flags=, pref=high, expire=29m\n"
	r.sys.ndpP = "2001:db8:1:1000::/64 if=feth100\nflags=ALO\n  advertised by\n    fe80::5a9c:fcff:fe10:2717%feth100 (reachable)\n"
	r.connect(plan.Full)
	if r.plane.cfg.Endpoint != netip.MustParseAddrPort("[2001:db8:113::1]:51820") {
		t.Fatalf("plane endpoint %s", r.plane.cfg.Endpoint)
	}
	inOrder(t, r.sys.commands(),
		"/sbin/route -n add -inet6 2001:db8:113::1/128 fe80::a0ee:1aff:febb:a664%en0",
		"/sbin/route -n add -inet6 ::/1 fe80::5a9c:fcff:fe10:2717%feth100",
	)
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if !r.sys.saw("/sbin/route -n delete -inet6 2001:db8:113::1/128 fe80::a0ee:1aff:febb:a664%en0") {
		t.Errorf("pin not undone:\n%s", strings.Join(r.sys.commands(), "\n"))
	}
}

func TestIPv6EndpointPinFollowsThePhysicalRouter(t *testing.T) {
	r := newRig(t)
	r.endpoint = "[2001:db8:113::1]:51820"
	r.sys.ifconfig = "\tinet6 2001:db8:1:1000:71:e678:8997:7881 prefixlen 64 autoconf secured\n"
	feth := "fe80::5a9c:fcff:fe10:2717%feth100 if=feth100, flags=, pref=high, expire=29m\n"
	r.sys.ndpR = "fe80::1%en0 if=en0, flags=OT, pref=medium, expire=2h\n" + feth
	r.sys.ndpP = "2001:db8:1:1000::/64 if=feth100\nflags=ALO\n  advertised by\n    fe80::5a9c:fcff:fe10:2717%feth100 (reachable)\n"
	s := r.connect(plan.Full)
	r.sys.ndpR = "fe80::2%en1 if=en1, flags=OT, pref=medium, expire=2h\n" + feth
	s.Health(context.Background())
	inOrder(t, r.sys.commands(),
		"/sbin/route -n delete -inet6 2001:db8:113::1/128 fe80::1%en0",
		"/sbin/route -n add -inet6 2001:db8:113::1/128 fe80::2%en1",
	)
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if !r.sys.saw("/sbin/route -n delete -inet6 2001:db8:113::1/128 fe80::2%en1") {
		t.Errorf("new pin not undone:\n%s", strings.Join(r.sys.commands(), "\n"))
	}
}

const (
	lanRouter6 = "fe80::5a9c:fcff:fe10:2717%feth100"
	v6Addr     = "\tinet6 2001:db8:1:1000:71:e678:8997:7881 prefixlen 64 autoconf secured\n"
)

func advertisedBy(router string) (ndpR, ndpP string) {
	return router + " if=feth100, flags=, pref=high, expire=29m\n",
		"2001:db8:1:1000::/64 if=feth100\nflags=ALO\n  advertised by\n    " + router + " (reachable)\n"
}

func TestIPv6SubnetRoutesGoThroughTheLANRouterAndNoDefault(t *testing.T) {
	r := newRig(t)
	r.sys.ifconfig = v6Addr
	r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
	s := r.connect(plan.Subnet, "10.20.0.0/16", "2001:db8:5::/48")
	if !r.sys.saw("/sbin/route -n add -inet6 2001:db8:5::/48 " + lanRouter6) {
		t.Fatalf("no IPv6 route:\n%s", strings.Join(r.sys.commands(), "\n"))
	}
	for _, c := range r.sys.commands() {
		if strings.Contains(c, "::/1") || strings.Contains(c, "8000::/1") || strings.Contains(c, "-inet6 default") {
			t.Errorf("subnet mode added an IPv6 default: %s", c)
		}
	}
	h := s.Health(context.Background())
	if len(h.PendingRoutes) != 0 || !slices.Contains(h.Routes, plan.Route{Dest: netip.MustParsePrefix("2001:db8:5::/48"), Via: plan.NextHop{Gateway: netip.MustParseAddr(lanRouter6)}}) {
		t.Fatalf("%+v", h)
	}

	r.sys.ndpR, r.sys.ndpP = advertisedBy("fe80::2%feth100")
	s.Health(context.Background())
	inOrder(t, r.sys.commands(), "/sbin/route -n delete -inet6 2001:db8:5::/48 "+lanRouter6, "/sbin/route -n add -inet6 2001:db8:5::/48 fe80::2%feth100")
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if !r.sys.saw("/sbin/route -n delete -inet6 2001:db8:5::/48 fe80::2%feth100") {
		t.Errorf("IPv6 route not undone:\n%s", strings.Join(r.sys.commands(), "\n"))
	}
}

func TestIPv6SubnetRouteThatAlreadyExists(t *testing.T) {
	for name, tc := range map[string]struct {
		iface string
		ok    bool
	}{
		"on the home LAN":    {"feth100", true},
		"on another network": {"en0", false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.sys.ifconfig = v6Addr
			r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
			r.sys.refuse["/sbin/route -n add -inet6 2001:db8:77::/48"] = "File exists"
			r.sys.get6 = "interface: " + tc.iface
			_, err := r.b.Connect(context.Background(), r.spec(plan.Subnet, "2001:db8:77::/48"))
			if (err == nil) != tc.ok {
				t.Fatalf("err %v", err)
			}
			if !tc.ok && slices.Contains(r.kinds(), "route6") {
				t.Error("undo would remove the other network's route")
			}
		})
	}
}

func TestIPv6SubnetRoutesStayPendingWithoutALANRouter(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Subnet, "2001:db8:5::/48")
	h := s.Health(context.Background())
	if h.State != daemon.SessionConnected || !slices.Equal(h.PendingRoutes, []netip.Prefix{netip.MustParsePrefix("2001:db8:5::/48")}) || r.sys.saw("/sbin/route -n add -inet6") {
		t.Fatalf("%+v", h)
	}
	r.sys.ifconfig = v6Addr
	r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
	if h := s.Health(context.Background()); len(h.PendingRoutes) != 0 || !r.sys.saw("/sbin/route -n add -inet6 2001:db8:5::/48 "+lanRouter6) {
		t.Fatalf("router not picked up: %+v", h)
	}
}

func TestIPv6EndpointInsideASubnetRouteIsPinned(t *testing.T) {
	r := newRig(t)
	r.endpoint = "[2001:db8:5::9]:51820"
	r.sys.ifconfig = v6Addr
	ndpR, ndpP := advertisedBy(lanRouter6)
	r.sys.ndpR, r.sys.ndpP = "fe80::1%en0 if=en0, flags=OT, pref=medium, expire=2h\n"+ndpR, ndpP
	r.connect(plan.Subnet, "2001:db8:5::/48")
	inOrder(t, r.sys.commands(), "/sbin/route -n add -inet6 2001:db8:5::9/128 fe80::1%en0", "/sbin/route -n add -inet6 2001:db8:5::/48 "+lanRouter6)
}

func TestIPv6SubnetRoutesGoPendingWhenTheLANRouterLeaves(t *testing.T) {
	r := newRig(t)
	r.sys.ifconfig = v6Addr
	r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
	s := r.connect(plan.Subnet, "2001:db8:5::/48")
	r.sys.ndpR, r.sys.ndpP = "", ""
	h := s.Health(context.Background())
	if !r.sys.saw("/sbin/route -n delete -inet6 2001:db8:5::/48 "+lanRouter6) || len(h.PendingRoutes) != 1 ||
		slices.ContainsFunc(h.Routes, func(x plan.Route) bool { return x.Dest.String() == "2001:db8:5::/48" }) {
		t.Fatalf("routes kept after the router left: %+v\n%s", h, strings.Join(r.sys.commands(), "\n"))
	}
	r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
	if h := s.Health(context.Background()); len(h.PendingRoutes) != 0 {
		t.Fatalf("not re-added: %+v", h)
	}
}

func TestShadowRemovesOverlappingRoutesAndUndoRestoresThem(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		t.Run(string(mode), func(t *testing.T) {
			r := newRig(t)
			r.sys.base = defaultRoutes +
				"192.168.160.128/25 link#15 UCS en0\n" +
				"192.168.161/24 172.20.10.2 UGSc en0\n" +
				"192.168.160.50 127.0.0.1 UHS lo0\n" +
				"192.168.0.0/16 172.20.10.2 UGSc en0\n"
			s := r.connect(mode)
			cmds := r.sys.commands()
			inOrder(t, cmds,
				"/sbin/route -n delete -net 192.168.161.0/24 172.20.10.2",
				"/sbin/route -n delete -net 192.168.160.128/25 -interface en0",
				"/sbin/route -n add -net 192.168.160.0/22 -interface feth100",
			)
			keep := []string{"192.168.160.50"}
			if mode == plan.Subnet {
				keep = append(keep, "192.168.0.0/16") // in Full mode every visited route goes
			}
			for _, kept := range keep {
				if r.sys.saw("/sbin/route -n delete -net " + kept) {
					t.Errorf("should not have shadowed %s", kept)
				}
			}
			if !slices.Contains(r.kinds(), "shadow") {
				t.Fatalf("shadow op not journalled: %v", r.kinds())
			}

			s.Close()
			beforeUndo := len(r.sys.commands())
			if err := r.undoAll(); err != nil {
				t.Fatal(err)
			}
			undo := r.sys.commands()[beforeUndo:]
			inOrder(t, undo,
				"/sbin/route -n delete -net 192.168.160.0/22 -interface feth100",
				"/sbin/route -n add -net 192.168.160.128/25 -interface en0",
				"/sbin/route -n add -net 192.168.161.0/24 172.20.10.2",
			)
		})
	}
}

func TestShadowRemovesHostRoutesAndUndoRestoresThemAsHostRoutes(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		t.Run(string(mode), func(t *testing.T) {
			r := newRig(t)
			r.sys.base += "192.168.160.1 172.20.10.1 UGHS en0\n"
			r.connect(mode).Close()
			if r.sys.find("192.168.160.1", true) {
				t.Fatal("host route inside the home LAN still there while connected")
			}
			if err := r.undoAll(); err != nil {
				t.Fatal(err)
			}
			if !r.sys.find("192.168.160.1", true) || r.sys.find("192.168.160.1/32", false) {
				t.Error("host route not restored as it was")
			}
		})
	}
}

func TestShadowNoticesARouteItCannotRemove(t *testing.T) {
	r := newRig(t)
	r.sys.base += "192.168.161/24 172.20.10.2 UGSc en0\n"
	r.sys.refuse["/sbin/route -n delete -net 192.168.161.0/24"] = "not in table"
	if _, err := r.b.Connect(context.Background(), r.spec(plan.Full)); err == nil {
		t.Fatal("connected with a home LAN route still on the physical network")
	}
}

func TestShadowDoesNotRestoreARouteThatWasAlreadyGone(t *testing.T) {
	r := newRig(t)
	r.sys.base += "192.168.161/24 172.20.10.2 UGSc en0\n"
	r.sys.vanish = "192.168.161.0/24"
	r.connect(plan.Full).Close()
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if r.sys.find("192.168.161.0/24", false) {
		t.Error("undo added a route that had gone before we removed it")
	}
}

func TestShadowKeepsPhysicalGatewayAndEndpointRoutes(t *testing.T) {
	r := newRig(t)
	r.sys.base = "Internet:\nDestination Gateway Flags Netif Expire\n" +
		"default 192.168.160.1 UGScg en0\n" +
		"192.168.160/24 link#15 UCS en0\n" +
		"192.168.162/23 link#16 UCS en1\n"
	s := r.connect(plan.Subnet)
	if r.sys.saw("/sbin/route -n delete -net 192.168.160.0/24") {
		t.Error("shadowed route covering physical gateway")
	}
	if !r.sys.saw("/sbin/route -n delete -net 192.168.162.0/23 -interface en1") {
		t.Error("did not shadow overlapping route on en1")
	}
	s.Close()
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if !r.sys.saw("/sbin/route -n add -net 192.168.162.0/23 -interface en1") {
		t.Error("did not restore shadowed route on undo")
	}
}

func TestUndoShadowIdempotencyAndErrors(t *testing.T) {
	for name, out := range map[string]string{
		"already exists":      "route: writing to routing socket: File exists",
		"gone interface":      "route: bad address: en9",
		"unreachable gateway": "route: writing to routing socket: Network is unreachable",
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.sys.fail["/sbin/route -n add -net "] = out
			op := journal.Op{Kind: "shadow", Args: map[string]string{"dest": "192.168.161.0/24", "gateway": "172.20.10.2"}}
			if err := r.b.Undo(context.Background(), op); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
	t.Run("real failure surfaces", func(t *testing.T) {
		r := newRig(t)
		r.sys.fail["/sbin/route -n add -net "] = "route: permission denied"
		op := journal.Op{Kind: "shadow", Args: map[string]string{"dest": "192.168.161.0/24", "interface": "en0"}}
		if err := r.b.Undo(context.Background(), op); err == nil {
			t.Fatal("permission error swallowed")
		}
	})
	t.Run("malformed shadow ops rejected", func(t *testing.T) {
		r := newRig(t)
		for _, op := range []journal.Op{
			{Kind: "shadow", Args: map[string]string{"dest": "bad", "interface": "en0"}},
			{Kind: "shadow", Args: map[string]string{"dest": "192.168.161.0/24", "gateway": "bad"}},
			{Kind: "shadow", Args: map[string]string{"dest": "192.168.161.0/24"}},
		} {
			if err := r.b.Undo(context.Background(), op); err == nil {
				t.Errorf("accepted malformed op %+v", op)
			}
		}
	})
}

func TestBlockLocalIPv6PolicyAndExemptions(t *testing.T) {
	t.Run("full mode block installs reject routes and undo removes them idempotently", func(t *testing.T) {
		r := newRig(t)
		sp := r.spec(plan.Full)
		sp.LocalIPv6 = plan.BlockIPv6
		s, err := r.b.Connect(context.Background(), sp)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range plan.IPv6BlockPrefixes {
			if !r.sys.saw("/sbin/route -n add -inet6 " + p.String() + " ::1 -reject") {
				t.Errorf("missing reject route for %s:\n%s", p, strings.Join(r.sys.commands(), "\n"))
			}
		}
		for _, c := range r.sys.commands() {
			if strings.Contains(c, "fe80:") && strings.Contains(c, "-reject") {
				t.Errorf("blocked link-local: %s", c)
			}
		}
		if !slices.Contains(r.kinds(), "block6") {
			t.Fatalf("block6 not journalled: %v", r.kinds())
		}
		s.Close()
		beforeUndo := len(r.sys.commands())
		if err := r.undoAll(); err != nil {
			t.Fatal(err)
		}
		undo := r.sys.commands()[beforeUndo:]
		for _, p := range plan.IPv6BlockPrefixes {
			if !slices.Contains(undo, "/sbin/route -n delete -inet6 "+p.String()+" ::1") {
				t.Errorf("undo did not remove %s:\n%s", p, strings.Join(undo, "\n"))
			}
		}
		if err := r.b.Undo(context.Background(), journal.Op{Kind: "block6", Args: map[string]string{"dest": "2000::/3"}}); err != nil {
			t.Fatalf("idempotent block6 undo failed: %v", err)
		}
		for _, bad := range []string{"", "bad", "192.168.0.0/16", "::ffff:192.168.0.1/128"} {
			if err := r.b.Undo(context.Background(), journal.Op{Kind: "block6", Args: map[string]string{"dest": bad}}); err == nil {
				t.Errorf("block6 undo accepted non-IPv6 or malformed dest %q", bad)
			}
		}
	})

	t.Run("full mode allow and subnet mode do not install reject routes", func(t *testing.T) {
		for name, sp := range map[string]struct {
			mode   plan.Mode
			policy plan.LocalIPv6
		}{
			"subnet block": {plan.Subnet, plan.BlockIPv6},
		} {
			t.Run(name, func(t *testing.T) {
				r := newRig(t)
				spec := r.spec(sp.mode)
				spec.LocalIPv6 = sp.policy
				if _, err := r.b.Connect(context.Background(), spec); err != nil {
					t.Fatal(err)
				}
				for _, c := range r.sys.commands() {
					if strings.Contains(c, "-reject") {
						t.Errorf("unexpected reject route: %s", c)
					}
				}
			})
		}
	})

	t.Run("IPv6 tunnel endpoint is pinned before reject routes", func(t *testing.T) {
		r := newRig(t)
		r.endpoint = "[2001:db8:113::1]:51820"
		r.sys.ndpR = "fe80::1%en0 if=en0, flags=OT, pref=medium, expire=2h\n"
		sp := r.spec(plan.Full)
		sp.LocalIPv6 = plan.BlockIPv6
		if _, err := r.b.Connect(context.Background(), sp); err != nil {
			t.Fatal(err)
		}
		inOrder(t, r.sys.commands(),
			"/sbin/route -n add -inet6 2001:db8:113::1/128 fe80::1%en0",
			"/sbin/route -n add -inet6 2000::/3 ::1 -reject",
		)
	})

	t.Run("unpinnable IPv6 tunnel endpoint skips block rather than severing the tunnel", func(t *testing.T) {
		r := newRig(t)
		r.endpoint = "[2001:db8:113::1]:51820"
		r.sys.ndpR = ""
		sp := r.spec(plan.Full)
		sp.LocalIPv6 = plan.BlockIPv6
		if _, err := r.b.Connect(context.Background(), sp); err != nil {
			t.Fatal(err)
		}
		for _, c := range r.sys.commands() {
			if strings.Contains(c, "-reject") {
				t.Errorf("installed reject route without pinning IPv6 endpoint: %s", c)
			}
		}
	})
}

func TestBlockLocalIPv6FollowsHomeIPv6AppearingAndDisappearing(t *testing.T) {
	r := newRig(t)
	sp := r.spec(plan.Full)
	sp.LocalIPv6 = plan.BlockIPv6
	s, err := r.b.Connect(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.kinds(), "block6") {
		t.Fatalf("expected initial block6 ops: %v", r.kinds())
	}

	r.sys.mu.Lock()
	r.sys.cmds = nil
	r.sys.ifconfig = v6Addr
	r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
	r.sys.mu.Unlock()
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected || h.IPv6 == "" {
		t.Fatalf("health after home IPv6 appeared: %+v", h)
	}
	inOrder(t, r.sys.commands(),
		"/sbin/route -n add -inet6 ::/1 "+lanRouter6,
		"/sbin/route -n add -inet6 8000::/1 "+lanRouter6,
		"/sbin/route -n delete -inet6 2000::/3 ::1",
	)
	if slices.Contains(r.kinds(), "block6") {
		t.Fatalf("block6 ops were not completed when home IPv6 appeared: %v", r.kinds())
	}

	r.sys.mu.Lock()
	r.sys.cmds = nil
	r.sys.ifconfig = ""
	r.sys.ndpR, r.sys.ndpP = "", ""
	r.sys.mu.Unlock()
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Fatalf("health after home IPv6 disappeared: %+v", h)
	}
	inOrder(t, r.sys.commands(),
		"/sbin/route -n add -inet6 2000::/3 ::1 -reject",
		"/sbin/route -n delete -inet6 ::/1 "+lanRouter6,
		"/sbin/route -n delete -inet6 8000::/1 "+lanRouter6,
	)
	if !slices.Contains(r.kinds(), "block6") {
		t.Fatalf("expected block6 ops after home IPv6 disappeared: %v", r.kinds())
	}
}

func TestAllowLocalIPv6DoesNotBlockWhenHomeIPv6Disappears(t *testing.T) {
	r := newRig(t)
	r.sys.ifconfig = v6Addr
	r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
	sp := r.spec(plan.Full)
	sp.LocalIPv6 = plan.AllowIPv6
	s, err := r.b.Connect(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	r.sys.mu.Lock()
	r.sys.cmds = nil
	r.sys.ifconfig = ""
	r.sys.ndpR, r.sys.ndpP = "", ""
	r.sys.mu.Unlock()
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Fatalf("health: %+v", h)
	}
	if !r.sys.saw("/sbin/route -n delete -inet6 ::/1 " + lanRouter6) {
		t.Fatalf("stale home IPv6 route not deleted:\n%s", strings.Join(r.sys.commands(), "\n"))
	}
	for _, c := range r.sys.commands() {
		if strings.Contains(c, "-reject") {
			t.Errorf("allow mode installed reject route: %s", c)
		}
	}
}

func TestIPv6StaysInTheTunnelWhileTheHomeRouterCannotBeRead(t *testing.T) {
	for _, tool := range []string{"/sbin/ifconfig feth100", "/usr/sbin/ndp -rn", "/usr/sbin/ndp -pn"} {
		t.Run(tool, func(t *testing.T) {
			r := newRig(t)
			r.sys.ifconfig = v6Addr
			r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
			sp := r.spec(plan.Full)
			sp.LocalIPv6 = plan.AllowIPv6
			s, err := r.b.Connect(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			r.sys.mu.Lock()
			r.sys.cmds = nil
			r.sys.fail[tool] = "interrupted"
			r.sys.mu.Unlock()
			h := s.Health(context.Background())
			if h.State != daemon.SessionConnected || !slices.ContainsFunc(h.Routes, func(r plan.Route) bool { return r.Dest.String() == "::/1" }) {
				t.Fatalf("health: %+v", h)
			}
			if r.sys.saw("/sbin/route -n delete -inet6 ::/1 " + lanRouter6) {
				t.Fatal("a failed reading removed the routes home")
			}
		})
	}
}

func TestOversizedLeasesAreRefusedAtConnectAndOnRenewal(t *testing.T) {
	huge := strings.Replace(getpacket, "255.255.252.0", "128.0.0.0", 1)
	r := newRig(t)
	r.sys.lease = huge
	if _, err := r.b.Connect(context.Background(), r.spec(plan.Subnet)); err == nil || !strings.Contains(err.Error(), "128.0.0.0/1") {
		t.Errorf("connect: %v", err)
	}
	r = newRig(t)
	s := r.connect(plan.Subnet)
	r.sys.lease = huge
	if h := s.Health(context.Background()); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "128.0.0.0/1") {
		t.Errorf("renewal: %+v", h)
	}
}

// feth100Routes are the ones macOS itself needs on the tunnel interface.
const feth100Routes = `169.254 link#20 UCS feth100
192.168.160/22 link#20 UCS feth100
192.168.160.1/32 link#20 UCS feth100
192.168.161.50/32 link#20 UCS feth100
224.0.0/4 link#20 UmCS feth100
255.255.255.255/32 link#20 UCS feth100
default 192.168.160.1 UGScIg feth100
`

const homeRoute = "198.51.100 192.168.160.1 UGSc feth100\n"

func TestSubnetModeDropsRoutesTheHomeLANAdds(t *testing.T) {
	r := newRig(t)
	r.sys.base += feth100Routes + homeRoute + "0/1 192.168.160.1 UGScg feth100\n128.0/1 192.168.160.1 UGSc feth100\n"
	s := r.connect(plan.Subnet, "10.20.0.0/16")
	gone := func(when string, dests ...string) {
		t.Helper()
		for _, d := range dests {
			if r.sys.find(d, false) {
				t.Errorf("%s: %s still goes through the tunnel", when, d)
			}
		}
	}
	gone("on connect", "198.51.100.0/24", "0.0.0.0/1", "128.0.0.0/1")

	r.sys.base += homeRoute
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Fatalf("%+v", h)
	}
	gone("added later", "198.51.100.0/24")

	if !strings.Contains(r.sys.base, feth100Routes) || !r.sys.find("10.20.0.0/16", false) {
		t.Errorf("removed a route that belongs there:\n%s\n%v", r.sys.base, r.sys.table)
	}
}

func TestSubnetModeTakesAChosenRouteTheHomeLANAlsoOffers(t *testing.T) {
	r := newRig(t)
	r.sys.base += "10.20/16 192.168.160.7 UGSc feth100\n"
	r.connect(plan.Subnet, "10.20.0.0/16")
	if !slices.Contains(r.sys.table, "10.20.0.0/16 192.168.160.1 UGS feth100") {
		t.Errorf("chosen route not installed: %v", r.sys.table)
	}
}

func TestFullModeKeepsRoutesTheHomeLANAdds(t *testing.T) {
	r := newRig(t)
	r.sys.base += homeRoute
	r.connect(plan.Full).Health(context.Background())
	if !r.sys.find("198.51.100.0/24", false) {
		t.Error("dropped a route to another part of the home network")
	}
}

func TestSubnetModeGivesUpOnARouteThatKeepsComingBack(t *testing.T) {
	r := newRig(t)
	r.sys.readds = homeRoute
	r.sys.base += homeRoute
	s := r.connect(plan.Subnet)
	for range 20 {
		if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
			t.Fatalf("%+v", h)
		}
	}
	n := 0
	for _, c := range r.sys.commands() {
		if strings.HasPrefix(c, "/sbin/route -n delete -net 198.51.100.0/24") {
			n++
		}
	}
	if n == 0 || n > 5 {
		t.Errorf("removed it %d times", n)
	}
}

func TestBridgeNeverRoutesThroughTheTunnel(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		t.Run(string(mode), func(t *testing.T) {
			r := newRig(t)
			r.sys.base += "203.0.113.9 192.168.160.1 UGHS feth100\n"
			s := r.connect(mode)
			if r.sys.find("203.0.113.9", true) {
				t.Error("kept the home LAN's route to the Bridge")
			}
			if !slices.Contains(r.sys.table, "203.0.113.9/32 172.20.10.1 UGS en0") {
				t.Errorf("no route to the Bridge on the physical network: %v", r.sys.table)
			}
			r.sys.base += "203.0.113.9 192.168.160.1 UGHS feth100\n"
			s.Health(context.Background())
			if r.sys.find("203.0.113.9", true) {
				t.Error("kept a later home LAN route to the Bridge")
			}
		})
	}
}

func TestAHomeRouteCannotTakeABridgeThatHasNoPin(t *testing.T) {
	const home = "172.20.10.0/29 192.168.160.1 UGSc feth100\n"
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		t.Run(string(mode), func(t *testing.T) {
			r := newRig(t)
			r.endpoint = bridgeRouter
			r.sys.base += home
			s := r.connect(mode)
			if r.sys.find("172.20.10.0/29", false) {
				t.Error("kept the route on connect")
			}
			r.sys.base += home
			s.Health(t.Context())
			if r.sys.find("172.20.10.0/29", false) {
				t.Error("kept a later route")
			}
		})
	}
}

func TestAHomeLANEqualToTheLocalSubnetSaysSo(t *testing.T) {
	r := newRig(t)
	r.endpoint = "192.168.160.1:51820"
	r.sys.base = "default 192.168.160.1 UGScg en0\n192.168.160/22 link#15 UCS en0\n"
	_, err := r.b.Connect(t.Context(), r.spec(plan.Full))
	if err == nil || !strings.Contains(err.Error(), "another network already uses 192.168.160.0/22") {
		t.Fatalf("%v", err)
	}
}

func TestSubnetModeRemovesALaterRouteIntoTheHomeLAN(t *testing.T) {
	r := newRig(t)
	const route = "192.168.161.0/24 172.20.10.1 UGSc en0\n"
	s := r.connect(plan.Subnet)
	r.sys.base += route
	if h := s.Health(t.Context()); h.State != daemon.SessionConnected || r.sys.find("192.168.161.0/24", false) {
		t.Fatalf("%s %s, routes:\n%s", h.State, h.Reason, r.sys.base)
	}
	for range 6 {
		r.sys.base = defaultRoutes + route
		if h := s.Health(t.Context()); h.State == daemon.SessionLost {
			if !strings.Contains(h.Reason, "192.168.161.0/24") {
				t.Fatalf("%s", h.Reason)
			}
			return
		}
	}
	t.Fatal("a route that keeps coming back went unreported")
}

func TestSubnetModeLeavesABridgeOnTheLocalNetworkUnpinned(t *testing.T) {
	r := newRig(t)
	r.endpoint = "172.20.10.4:51820"
	r.connect(plan.Subnet)
	if r.sys.saw("/sbin/route -n add -net 172.20.10.4/32") {
		t.Error("sent a neighbour's traffic by way of the router")
	}
}

func TestSubnetModePinsAnIPv6BridgeBeforeHomeIPv6(t *testing.T) {
	r := newRig(t)
	r.endpoint = "[2001:db8:1:1000::9]:51820" // inside the home LAN's own prefix
	r.sys.ifconfig = v6Addr
	ndpR, ndpP := advertisedBy(lanRouter6)
	r.sys.ndpR, r.sys.ndpP = "fe80::1%en0 if=en0, flags=OT, pref=medium, expire=2h\n"+ndpR, ndpP
	r.connect(plan.Subnet)
	inOrder(t, r.sys.commands(), "/sbin/route -n add -inet6 2001:db8:1:1000::9/128 fe80::1%en0", "/usr/sbin/ipconfig set feth100 AUTOMATIC-V6")
}

func TestSubnetModeDropsIPv6RoutesTheHomeLANAdds(t *testing.T) {
	const kept = `default fe80::1%en0 UGcg en0
default fe80::5a9c:fcff:fe10:2717%feth100 UGcIg feth100
2001:db8:1:1000::/64 link#20 UC feth100
2001:db8:1:1000:71:e678:8997:7881 62:3a:df:a4:21:d3 UHL lo0
2001:db8:113::/64 link#15 UC en0
fe80::%feth100/64 link#20 UCI feth100
ff02::%feth100/32 link#20 UmCI feth100
`
	const home = "2001:db8:198::/48 fe80::5a9c:fcff:fe10:2717%feth100 UGc feth100\n2001:db8::/32 link#20 UC feth100\n"
	r := newRig(t)
	r.sys.ifconfig = v6Addr
	r.sys.ndpR, r.sys.ndpP = advertisedBy(lanRouter6)
	r.sys.base6 = kept + home
	s := r.connect(plan.Subnet, "2001:db8:5::/48")
	check := func(when string) {
		t.Helper()
		if strings.TrimSpace(r.sys.base6) != strings.TrimSpace(kept) {
			t.Errorf("%s:\n%s", when, r.sys.base6)
		}
		if !slices.Contains(r.sys.table, "v6 2001:db8:5::/48 "+lanRouter6) {
			t.Errorf("%s: chosen route gone: %v", when, r.sys.table)
		}
	}
	check("on connect")
	r.sys.base6 = kept + home
	s.Health(context.Background())
	check("added later")
}

const (
	routerRoute  = "172.20.10.1/32 link#15 UCS en0\n"
	elsewhere    = "default 10.0.0.1 UGScg en0\n10/24 link#15 UCS en0\n"
	bridgeRouter = "172.20.10.1:51820"
)

func TestBridgeThatIsTheLocalRouter(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		t.Run(string(mode), func(t *testing.T) {
			r := newRig(t)
			r.endpoint = bridgeRouter
			r.sys.base += routerRoute
			s := r.connect(mode)
			for range 3 {
				if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
					t.Fatalf("%+v", h)
				}
			}
			s.Close()
			if err := r.undoAll(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(r.sys.base, routerRoute) {
				t.Errorf("the Mac's own route to its router is gone:\n%s", r.sys.base)
			}
		})
	}
}

func TestBridgePinFollowsTheMacBetweenNetworks(t *testing.T) {
	const pin = "172.20.10.1/32 10.0.0.1 UGS en0"
	r := newRig(t)
	r.endpoint = bridgeRouter
	home := defaultRoutes + routerRoute
	r.sys.base = home
	s := r.connect(plan.Full)

	r.sys.base = elsewhere
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected || !slices.Contains(r.sys.table, pin) {
		t.Fatalf("away from the Bridge: %+v, routes %v", h, r.sys.table)
	}

	r.sys.base = home
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected || slices.Contains(r.sys.table, pin) {
		t.Fatalf("back with the Bridge: %+v, routes %v", h, r.sys.table)
	}
	s.Close()
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.sys.base, routerRoute) {
		t.Errorf("the Mac's own route to its router is gone:\n%s", r.sys.base)
	}
}

func TestBridgeInsideTheHomeLANIsPinnedOnAWiderLocalNetwork(t *testing.T) {
	r := newRig(t)
	r.endpoint = "192.168.161.9:51820"
	r.sys.base = "default 192.168.0.1 UGScg en0\n192.168 link#15 UCS en0\n"
	r.connect(plan.Full)
	if !r.sys.saw("/sbin/route -n add -net 192.168.161.9/32 192.168.0.1") {
		t.Error("the Bridge's traffic would go into its own tunnel")
	}
}

func TestBridgeOnALocalNetworkWithoutARouter(t *testing.T) {
	r := newRig(t)
	r.endpoint = "172.20.10.4:51820"
	r.sys.base = "172.20.10/28 link#15 UCS en0\n"
	r.connect(plan.Full)
}

func TestConnectRefusesALeaseOutsideTheReportedSubnets(t *testing.T) {
	r := newRig(t)
	spec := r.spec(plan.Full)
	spec.LANs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	_, err := r.b.Connect(context.Background(), spec)
	var outside *plan.OutsideLANsError
	if !errors.As(err, &outside) || r.plane.stopped == 0 {
		t.Fatalf("err %v, plane stopped %d", err, r.plane.stopped)
	}
	if err := r.undoAll(); err != nil || len(r.j.Pending()) != 0 {
		t.Fatalf("undo %v, pending %v", err, r.kinds())
	}
	inOrder(t, r.sys.commands(), "/usr/sbin/ipconfig set feth100 DHCP", "/usr/sbin/ipconfig set feth100 NONE")
}

func TestARenewalOutsideTheReportedSubnetsLosesTheSession(t *testing.T) {
	r := newRig(t)
	spec := r.spec(plan.Full)
	spec.LANs = []netip.Prefix{netip.MustParsePrefix("192.168.160.0/22")}
	s, err := r.b.Connect(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	r.sys.lease = strings.Replace(getpacket, "255.255.252.0", "255.255.240.0", 1)
	if h := s.Health(context.Background()); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "192.168.160.0/20") {
		t.Fatalf("%+v", h)
	}
}
