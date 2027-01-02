package windows_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dnsforward"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/vxlan"
	"github.com/applied-chaos/lanroam/internal/windows"
)

const (
	tapGUID  = "{TAP}"
	ethGUID  = "{ETH}"
	wifiGUID = "{WIFI}"
)

var (
	addr = netip.MustParseAddr
	pfx  = netip.MustParsePrefix
)

// system fakes Windows: a routing table, addresses and a log of the changes made.
type system struct {
	mu        sync.Mutex
	adapter   windows.Adapter
	missing   bool
	config    windows.AdapterConfig
	table     []windows.Route
	addrs     map[string][]windows.Address
	addrsErr  error
	lease     *plan.Lease
	onlyDNS   bool             // DNS is held to the adapter
	names     [][]windows.Pass // what each of those blocks now in place lets through
	dnsErr    error
	routed    []string   // "domain -> servers"
	held6     netip.Addr // the one IPv6 address still allowed while the rest is blocked
	block6Err error
	blocks    [][]windows.Pass // blocks of all traffic now in place
	lanBlocks []windows.LANBlock
	lanErr    error
	ifaces    []windows.Interface
	servers   map[string][]netip.Addr
	log       []string
	t         *testing.T
	crashIn   int // the change to crash after, 0 for never
	onAdd     func(windows.Route) error

	onDelete  func(windows.Route) error
	routesErr error
}

func newSystem() *system {
	return &system{
		adapter: windows.Adapter{GUID: tapGUID, Name: "LANRoam"},
		table: []windows.Route{
			{Dest: pfx("0.0.0.0/0"), Iface: ethGUID, Gateway: addr("172.20.10.1"), IfaceMetric: 25},
			{Dest: pfx("172.20.10.0/28"), Iface: ethGUID, Metric: 256, IfaceMetric: 25},
		},
		addrs: map[string][]windows.Address{ethGUID: {{Prefix: pfx("172.20.10.4/28"), Preferred: true}}},
		lease: &plan.Lease{Address: addr("192.168.161.50"), Subnet: pfx("192.168.160.0/22"), Router: addr("192.168.160.1"), DNS: []netip.Addr{addr("192.168.160.1"), addr("1.1.1.1")}, Domain: "home.lan"},
	}
}

func (s *system) Adapter() (windows.Adapter, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.missing {
		return windows.Adapter{}, windows.ErrNoAdapter
	}
	return s.adapter, nil
}

func (s *system) Prepare(_ context.Context, c windows.AdapterConfig) error {
	s.mu.Lock()
	s.config = c
	s.mu.Unlock()
	return s.Reset(c.GUID)
}

func (s *system) Reset(guid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = append(s.log, "reset "+guid)
	if guid != s.adapter.GUID {
		return nil
	}
	delete(s.addrs, guid)
	s.table = slices.DeleteFunc(s.table, func(r windows.Route) bool { return r.Iface == guid })
	return nil
}

func (s *system) Routes() ([]windows.Route, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.table), s.routesErr
}

func sameRoute(r windows.Route) func(windows.Route) bool {
	return func(o windows.Route) bool { return r.Dest == o.Dest && r.Iface == o.Iface && r.Gateway == o.Gateway }
}

func show(r windows.Route) string {
	via := r.Iface
	if r.Gateway.IsValid() {
		via += " " + r.Gateway.String()
	}
	return r.Dest.String() + " " + via
}

func (s *system) AddRoute(r windows.Route) error {
	defer s.changed()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onAdd != nil {
		if err := s.onAdd(r); err != nil {
			return err
		}
	}
	s.log = append(s.log, "add "+show(r))
	if !slices.ContainsFunc(s.table, sameRoute(r)) {
		s.table = append(s.table, r)
	}
	return nil
}

func (s *system) DeleteRoute(r windows.Route) (bool, error) {
	defer s.changed()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onDelete != nil {
		if err := s.onDelete(r); err != nil {
			return false, err
		}
	}
	s.log = append(s.log, "delete "+show(r))
	existed := slices.ContainsFunc(s.table, sameRoute(r))
	s.table = slices.DeleteFunc(s.table, sameRoute(r))
	return existed, nil
}

func (s *system) Addresses(guid string) ([]windows.Address, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.addrs[guid]), s.addrsErr
}

func (s *system) Index(guid string) (uint32, error) {
	return map[string]uint32{tapGUID: 24, ethGUID: 11, wifiGUID: 12}[guid], nil
}

func (s *system) Lease(string) (plan.Lease, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease == nil {
		return plan.Lease{}, false
	}
	return *s.lease, true
}

func (s *system) OnlyDNS(allow []windows.Pass) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dnsErr != nil {
		return nil, s.dnsErr
	}
	s.onlyDNS, s.names = true, append(s.names, allow)
	return func() {
		s.edit(func() {
			if s.names = s.names[1:]; len(s.names) > 0 {
				return
			}
			s.onlyDNS = false
			s.log = append(s.log, "unblock names")
			if len(s.addrs[tapGUID]) > 0 && s.lease != nil && len(s.lease.DNS) > 0 {
				s.t.Error("DNS was released with the LAN's lease still on the adapter")
			}
		})
	}, nil
}

func (s *system) BlockAll(except []windows.Pass) (func(), error) {
	s.edit(func() { s.blocks = append(s.blocks, except) })
	return func() {
		s.edit(func() {
			if s.blocks = s.blocks[1:]; len(s.blocks) == 0 {
				s.log = append(s.log, "unblock all")
			}
		})
	}, nil
}

func (s *system) Interfaces() ([]windows.Interface, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ifaces), nil
}

func (s *system) BlockLocalLAN(b windows.LANBlock) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lanErr != nil {
		return nil, s.lanErr
	}
	s.lanBlocks = append(s.lanBlocks, b)
	return func() {
		s.edit(func() {
			if s.lanBlocks = s.lanBlocks[1:]; len(s.lanBlocks) == 0 {
				s.log = append(s.log, "unblock lan")
			}
		})
	}, nil
}

func (s *system) Nameservers(guid string) []netip.Addr { return s.servers[guid] }

func (s *system) BlockIPv6(_ string, endpoint netip.Addr) (func(), error) {
	if s.block6Err != nil {
		return nil, s.block6Err
	}
	s.edit(func() {
		s.held6 = endpoint
		s.log = append(s.log, "block6 "+endpoint.String())
	})
	return func() {
		s.edit(func() {
			s.held6 = netip.Addr{}
			s.log = append(s.log, "unblock6")
		})
	}, nil
}

func (s *system) RouteDNS(domains []string, servers []netip.Addr) error {
	s.edit(func() { s.routed = []string{fmt.Sprint(domains, " -> ", servers)} })
	s.changed()
	return nil
}

// crash is what changed panics with to play a process that ends right after one of its changes.
type crash struct{}

func (s *system) changed() {
	if s.crashIn > 0 {
		if s.crashIn--; s.crashIn == 0 {
			panic(crash{})
		}
	}
}

func (s *system) UnrouteDNS() error { s.edit(func() { s.routed = nil }); return nil }

func (s *system) edit(f func()) { s.mu.Lock(); defer s.mu.Unlock(); f() }

func (s *system) routes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.table {
		out = append(out, show(r))
	}
	return out
}

type fakePlane struct {
	sys     *system
	cfg     windows.PlaneConfig
	started bool
	stopped int
	link    bool
	// heldAtLink is whether DNS was already held to the adapter when the link came up.
	heldAtLink bool
	bound      []uint32
	age        time.Duration
	noShake    bool
	router     netip.Addr
	err        error
	rtt        time.Duration
	pingErr    error
}

func (p *fakePlane) Start() error { p.started = true; return nil }
func (p *fakePlane) Stop() {
	if p.sys.routed != nil {
		p.sys.t.Error("the plane stopped with DNS still sent to the LAN")
	}
	p.stopped++
	p.link = false
}

// SetLink plays Windows' DHCP client: a lease brings its address and the LAN's own route.
func (p *fakePlane) SetLink(up bool) error {
	p.link = up
	p.heldAtLink = p.sys.onlyDNS
	if p.sys.lease != nil {
		l := *p.sys.lease
		p.sys.edit(func() {
			p.sys.addrs[tapGUID] = append(p.sys.addrs[tapGUID], windows.Address{Prefix: netip.PrefixFrom(l.Address, l.Subnet.Bits()), Preferred: true})
			p.sys.table = append(p.sys.table, windows.Route{Dest: l.Subnet, Iface: tapGUID, Metric: 256, IfaceMetric: 5})
		})
	}
	return nil
}
func (p *fakePlane) Rebind(i uint32) error { p.bound = append(p.bound, i); return nil }
func (p *fakePlane) HandshakeAge() (time.Duration, bool) {
	return p.age, !p.noShake
}
func (p *fakePlane) Router6(netip.Addr) (netip.Addr, bool) { return p.router, p.router.IsValid() }
func (p *fakePlane) Stats() (uint64, uint64)               { return 7, 9 }
func (p *fakePlane) Ping(context.Context) (time.Duration, error) {
	if p.pingErr != nil {
		return 0, p.pingErr
	}
	return p.rtt, nil
}
func (p *fakePlane) Err() error { return p.err }

// forwarder fakes the DNS forwarder. It checks that the rule never points at it while it is closed.
type forwarder struct {
	sys  *system
	mu   sync.Mutex
	net  *dnsforward.Network
	sets int
	done chan struct{}
	once sync.Once
	err  error
}

func (f *forwarder) Addr() netip.AddrPort { return netip.MustParseAddrPort("127.83.0.1:53") }
func (f *forwarder) SetNetwork(n *dnsforward.Network) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.net = n
	f.sets++
}
func (f *forwarder) Done() <-chan struct{} { return f.done }
func (f *forwarder) Err() error            { return f.err }
func (f *forwarder) Close() {
	if strings.Contains(strings.Join(f.sys.rules(), ""), "127.83.0.1") {
		f.sys.t.Error("the forwarder closed with names still sent to it")
	}
	f.stop(nil)
}
func (f *forwarder) stop(err error) { f.once.Do(func() { f.err = err; close(f.done) }) }
func (f *forwarder) network() dnsforward.Network {
	f.mu.Lock()
	defer f.mu.Unlock()
	return dnsforward.Network{Servers: f.net.Servers, Link: f.net.Link, LocalDomains: f.net.LocalDomains}
}

func (s *system) rules() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.routed)
}

type rig struct {
	t     *testing.T
	sys   *system
	plane *fakePlane
	b     *windows.Backend
	j     *journal.Journal
	now   time.Time
	fwd   *forwarder
	noFwd error            // why the forwarder cannot start
	at    []netip.AddrPort // where it was last asked to start
	mu    sync.Mutex
	later []func()
}

// settle runs what the backend put off.
func (r *rig) settle() {
	r.mu.Lock()
	fs := r.later
	r.later = nil
	r.mu.Unlock()
	for _, f := range fs {
		f()
	}
}

func (r *rig) forwarder() *forwarder { r.mu.Lock(); defer r.mu.Unlock(); return r.fwd }

func (r *rig) eventually(what string, ok func() bool) {
	r.t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			r.t.Fatalf("no %s; rules %v", what, r.sys.rules())
		}
	}
}

func newRig(t *testing.T) *rig {
	t.Helper()
	j, err := journal.Open(filepath.Join(t.TempDir(), "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	r := &rig{t: t, sys: newSystem(), j: j}
	r.sys.t = t
	r.plane = &fakePlane{sys: r.sys}
	r.b = &windows.Backend{
		System:   r.sys,
		NewPlane: func(c windows.PlaneConfig) (windows.Plane, error) { r.plane.cfg = c; return r.plane, nil },
		Sleep:    func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
		Now:      func() time.Time { return r.now },
		Log:      slog.New(slog.DiscardHandler),
		After:    func(_ time.Duration, f func()) { r.mu.Lock(); defer r.mu.Unlock(); r.later = append(r.later, f) },
		Forward: func(at []netip.AddrPort, n *dnsforward.Network) (windows.Forwarder, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.at = at
			if r.noFwd != nil {
				return nil, r.noFwd
			}
			r.fwd = &forwarder{sys: r.sys, net: n, done: make(chan struct{})}
			return r.fwd, nil
		},
	}
	return r
}

func (r *rig) spec(mode plan.Mode, routes ...string) daemon.Spec {
	sp := daemon.Spec{Network: "net-1", MACSeed: "dev-1", Mode: mode, Journal: r.j, Conn: state.Connection{
		PrivateKey: state.Key{1}, BridgeKey: state.Key{2}, PSK: state.Key{3}, Endpoint: netip.MustParseAddrPort("203.0.113.9:51820"),
		Device: addr("100.96.0.2"), Bridge: addr("100.96.0.1"), MTU: 1420, Keepalive: 25,
	}}
	for _, p := range routes {
		sp.Routes = append(sp.Routes, pfx(p))
	}
	return sp
}

func (r *rig) connect(sp daemon.Spec) daemon.Session {
	r.t.Helper()
	s, err := r.b.Connect(context.Background(), sp)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) undoAll() {
	r.t.Helper()
	if err := r.j.Replay(func(op journal.Op) error { return r.b.Undo(context.Background(), op) }); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) has(route string) bool { return slices.Contains(r.sys.routes(), route) }

func TestConnectFullMode(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Full))
	c := r.plane.cfg
	if !r.plane.started || !r.plane.link || c.Adapter != tapGUID || c.MTU != 1420 || c.PresharedKey != (state.Key{3}) || c.MAC.String() != vxlan.MAC("dev-1").String() {
		t.Fatalf("plane %+v", r.plane)
	}
	if r.sys.config.MTU != 1370 || r.sys.config.NoGeneralDNS || r.sys.config.MAC.String() != vxlan.MAC("dev-1").String() {
		t.Errorf("adapter config %+v", r.sys.config)
	}
	for _, want := range []string{"203.0.113.9/32 {ETH} 172.20.10.1", "0.0.0.0/1 {TAP} 192.168.160.1", "128.0.0.0/1 {TAP} 192.168.160.1"} {
		if !r.has(want) {
			t.Errorf("no route %s in %v", want, r.sys.routes())
		}
	}
	if pin, def := slices.Index(r.sys.log, "add 203.0.113.9/32 {ETH} 172.20.10.1"), slices.Index(r.sys.log, "add 0.0.0.0/1 {TAP} 192.168.160.1"); pin > def {
		t.Error("the endpoint must be pinned before the default moves")
	}
	if !slices.Equal(r.plane.bound, []uint32{11}) {
		t.Errorf("socket bound to %v, want the physical interface", r.plane.bound)
	}
	if !r.sys.onlyDNS || !slices.Equal(r.sys.routed, []string{"[.] -> [127.83.0.1]"}) {
		t.Errorf("DNS held to the LAN %v, rules %v", r.sys.onlyDNS, r.sys.routed)
	}
	h := s.Health(context.Background())
	if h.State != daemon.SessionConnected || h.Lease != "192.168.161.50" || h.RxBytes != 7 || h.TxBytes != 9 {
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

func TestConnectSubnetMode(t *testing.T) {
	r := newRig(t)
	r.connect(r.spec(plan.Subnet, "10.20.0.0/16"))
	if !r.has("10.20.0.0/16 {TAP} 192.168.160.1") {
		t.Errorf("routes %v", r.sys.routes())
	}
	for _, bad := range []string{"0.0.0.0/1", "203.0.113.9"} {
		if strings.Contains(strings.Join(r.sys.log, "\n"), bad) {
			t.Errorf("subnet mode touched %s", bad)
		}
	}
	if want := "[home.lan] -> [192.168.160.1 1.1.1.1]"; r.sys.onlyDNS || !r.sys.config.NoGeneralDNS || !slices.Equal(r.sys.routed, []string{want}) {
		t.Errorf("subnet mode must only take the LAN's own names: rules %v, config %+v", r.sys.routed, r.sys.config)
	}
}

func TestSubnetModeDoesNotSendAPublicSuffixHome(t *testing.T) {
	r := newRig(t)
	r.sys.lease.Domain = "com"
	s := r.connect(r.spec(plan.Subnet))
	if h := s.Health(t.Context()); h.RefusedDomain != "com" || r.sys.rules() != nil {
		t.Errorf("refused %q, rules %v", h.RefusedDomain, r.sys.rules())
	}

	r = newRig(t)
	s = r.connect(r.spec(plan.Subnet))
	want := r.sys.rules()
	r.sys.edit(func() { l := *r.sys.lease; l.Domain = "co.uk"; r.sys.lease = &l })
	if h := s.Health(t.Context()); h.RefusedDomain != "co.uk" || want == nil || !slices.Equal(r.sys.rules(), want) {
		t.Errorf("after a renewal: refused %q, rules %v, want %v", h.RefusedDomain, r.sys.rules(), want)
	}
}

func TestAHomeDomainFixedDuringASessionIsTakenUp(t *testing.T) {
	r := newRig(t)
	r.sys.lease.Domain = "com"
	s := r.connect(r.spec(plan.Subnet))
	r.sys.edit(func() { l := *r.sys.lease; l.Domain = "home.lan"; r.sys.lease = &l })
	if h := s.Health(t.Context()); h.RefusedDomain != "" || r.sys.onlyDNS || !slices.Equal(r.sys.rules(), []string{"[home.lan] -> [192.168.160.1 1.1.1.1]"}) {
		t.Errorf("refused %q, all names %v, rules %v", h.RefusedDomain, r.sys.onlyDNS, r.sys.rules())
	}
}

func TestSubnetRouteOverTheEndpointIsPinned(t *testing.T) {
	r := newRig(t)
	r.connect(r.spec(plan.Subnet, "203.0.113.0/24"))
	if !r.has("203.0.113.9/32 {ETH} 172.20.10.1") {
		t.Errorf("routes %v", r.sys.routes())
	}
}

func TestUndoRestoresTheTable(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		r := newRig(t)
		r.sys.table = append(r.sys.table, windows.Route{Dest: pfx("192.168.161.0/24"), Iface: ethGUID, Gateway: addr("172.20.10.2"), Metric: 7})
		before := r.sys.routes()
		s := r.connect(r.spec(mode))
		if r.has("192.168.161.0/24 {ETH} 172.20.10.2") {
			t.Error("a route inside the home LAN was not shadowed")
		}
		s.Close()
		s.Close()
		if r.sys.onlyDNS {
			t.Error("closing left DNS restricted")
		}
		r.undoAll()
		if r.sys.routed != nil {
			t.Errorf("undo left DNS rules %v", r.sys.routed)
		}
		if got := r.sys.routes(); !slices.Equal(got, before) {
			t.Errorf("%s: table %v, want %v", mode, got, before)
		}
		if got := r.sys.table[len(r.sys.table)-1].Metric; got != 7 {
			t.Errorf("shadowed route restored with metric %d", got)
		}
	}
}

func TestUndoAfterACrashAtAnyChange(t *testing.T) {
	inside := windows.Route{Dest: pfx("192.168.161.0/24"), Iface: ethGUID, Gateway: addr("172.20.10.2")}
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		for n := 1; ; n++ {
			r := newRig(t)
			r.sys.table = append(r.sys.table, inside)
			before := r.sys.routes()
			r.sys.crashIn = n
			crashed := func() (crashed bool) {
				defer func() {
					if _, ok := recover().(crash); ok {
						crashed = true
					}
				}()
				r.connect(r.spec(mode, "10.20.0.0/16"))
				return false
			}()
			if !crashed {
				if n < 4 {
					t.Fatalf("%s: only %d changes, so this proves little", mode, n-1)
				}
				t.Logf("%s: crashed after each of %d changes", mode, n-1)
				break
			}
			r.sys.crashIn = 0
			r.sys.onlyDNS, r.sys.names = false, nil // Windows ends the block with the process
			r.undoAll()
			if got := r.sys.routes(); !slices.Equal(got, before) || r.sys.routed != nil {
				t.Errorf("%s, crash after change %d: table %v, want %v; DNS rules %v", mode, n, got, before, r.sys.routed)
			}
		}
	}
}

func TestUndoIsIdempotent(t *testing.T) {
	r := newRig(t)
	before := r.sys.routes()
	r.connect(r.spec(plan.Full))
	ops := r.j.Pending()
	for range 2 {
		for _, op := range slices.Backward(ops) {
			if err := r.b.Undo(context.Background(), op); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := r.sys.routes(); !slices.Equal(got, before) {
		t.Errorf("table %v, want %v", got, before)
	}
}

func TestARouteThatWasAlreadyThereIsKept(t *testing.T) {
	r := newRig(t)
	own := windows.Route{Dest: pfx("203.0.113.9/32"), Iface: ethGUID, Gateway: addr("172.20.10.1")}
	r.sys.table = append(r.sys.table, own)
	r.connect(r.spec(plan.Full))
	r.undoAll()
	if !r.has(show(own)) {
		t.Error("undo removed a route the user had")
	}
}

func TestARouteThatWasAlreadyGoneIsNotRestored(t *testing.T) {
	r := newRig(t)
	gone := windows.Route{Dest: pfx("192.168.161.0/24"), Iface: ethGUID, Gateway: addr("172.20.10.1")}
	r.sys.table = append(r.sys.table, gone)
	r.sys.onDelete = func(ro windows.Route) error {
		r.sys.table = slices.DeleteFunc(r.sys.table, sameRoute(ro))
		return nil
	}
	r.connect(r.spec(plan.Subnet))
	r.sys.edit(func() { r.sys.onDelete = nil })
	r.undoAll()
	if r.has(show(gone)) {
		t.Error("undo added a route that something else had removed")
	}
}

func TestHomeAddressesWinOverALocalNetworkInsideTheHomeSubnet(t *testing.T) {
	for _, mode := range []plan.Mode{plan.Full, plan.Subnet} {
		r := newRig(t)
		r.sys.table = []windows.Route{
			{Dest: pfx("0.0.0.0/0"), Iface: ethGUID, Gateway: addr("192.168.161.1"), IfaceMetric: 25},
			{Dest: pfx("192.168.161.0/24"), Iface: ethGUID, Metric: 256, IfaceMetric: 25},
		}
		before := r.sys.routes()
		s := r.connect(r.spec(mode))
		for range 2 {
			var home int
			for _, ro := range r.sys.table {
				if ro.Iface == tapGUID && (ro.Dest == pfx("192.168.161.0/25") || ro.Dest == pfx("192.168.161.128/25")) {
					home++
				}
			}
			if home != 2 || !slices.ContainsFunc(r.sys.table, func(ro windows.Route) bool { return ro.Dest == pfx("192.168.161.0/24") && ro.Iface == ethGUID }) {
				t.Errorf("%s: %v", mode, r.sys.routes())
			}
			if h := s.Health(t.Context()); h.State != daemon.SessionConnected {
				t.Fatalf("health %+v", h)
			}
		}
		r.undoAll()
		if got := r.sys.routes(); !slices.Equal(got, before) {
			t.Errorf("%s: after disconnecting %v, want %v", mode, got, before)
		}
	}
}

func TestShadowedRouteStaysOutOnAnotherNetwork(t *testing.T) {
	r := newRig(t)
	r.sys.table = append(r.sys.table, windows.Route{Dest: pfx("192.168.161.0/24"), Iface: ethGUID, Gateway: addr("172.20.10.2")})
	r.connect(r.spec(plan.Subnet))
	r.sys.edit(func() { r.sys.addrs[ethGUID] = []windows.Address{{Prefix: pfx("10.1.1.5/24"), Preferred: true}} })
	r.undoAll()
	if r.has("192.168.161.0/24 {ETH} 172.20.10.2") {
		t.Error("a route of the old network came back on the new one")
	}
}

func TestEveryChangeIsJournalledFirst(t *testing.T) {
	r := newRig(t)
	r.sys.onAdd = func(ro windows.Route) error {
		if !slices.ContainsFunc(r.j.Pending(), func(op journal.Op) bool { return op.Args["dest"] == ro.Dest.String() && op.Network == "net-1" }) {
			t.Errorf("%s added before it was journalled", ro.Dest)
		}
		return nil
	}
	r.connect(r.spec(plan.Full))
	if ops := r.j.Pending(); ops[0].Kind != "adapter" || ops[0].Args["guid"] != tapGUID {
		t.Errorf("first op %+v", ops[0])
	}
}

func TestConnectFailures(t *testing.T) {
	boom := errors.New("boom")
	for name, tc := range map[string]struct {
		set  func(*rig)
		want error
		text string
	}{
		"no adapter":   {func(r *rig) { r.sys.missing = true }, windows.ErrNoAdapter, ""},
		"no handshake": {func(r *rig) { r.plane.noShake = true }, daemon.ErrNoHandshake, ""},
		"no lease":     {func(r *rig) { r.sys.lease = nil }, nil, "no DHCP lease"},
		"huge lease":   {func(r *rig) { r.sys.lease.Subnet = pfx("192.0.0.0/8") }, nil, "192.0.0.0/8"},
		"offline":      {func(r *rig) { r.sys.table = nil }, nil, "no route to the bridge endpoint"},
		"route fails":  {func(r *rig) { r.sys.onAdd = func(windows.Route) error { return boom } }, boom, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			tc.set(r)
			_, err := r.b.Connect(context.Background(), r.spec(plan.Full))
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("err %v", err)
			}
			if r.plane.started && r.plane.stopped == 0 {
				t.Error("the data plane was left running")
			}
		})
	}
}

func TestConnectLogsTheDriverVersion(t *testing.T) {
	for version, want := range map[string]string{
		"9.27.0.0": "9.27.0.0", "9.24.7.601": "9.24.7.601 (LANRoam is tested with 9.27.0.0)", "": "of unknown version",
	} {
		r := newRig(t)
		r.sys.adapter.Driver = version
		var buf bytes.Buffer
		r.b.Log = slog.New(slog.NewJSONHandler(&buf, nil))
		r.connect(r.spec(plan.Subnet))
		var matched bool
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			var rec map[string]any
			if json.Unmarshal([]byte(line), &rec) == nil && rec["driver"] == want {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("%q: log lacks driver %q:\n%s", version, want, buf.String())
		}
	}
}

func TestFullModeHoldsDNSBeforeTheLease(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Full))
	if !r.plane.heldAtLink {
		t.Error("the LAN's domain could be looked up on the local network before the block was in")
	}
	s.Close()
	r.undoAll()
	r.plane.heldAtLink = false
	r.connect(r.spec(plan.Full)).Close()
	if !r.plane.heldAtLink {
		t.Error("a reconnect let the lease in before the block")
	}
	if r = newRig(t); r.connect(r.spec(plan.Subnet)) == nil || r.plane.heldAtLink {
		t.Error("subnet mode blocked DNS")
	}
}

const straight = "[.] -> [192.168.160.1 1.1.1.1]"

func TestFullModeForwardsNames(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Full))
	n := r.fwd.network()
	if want := []netip.AddrPort{netip.MustParseAddrPort("192.168.160.1:53"), netip.MustParseAddrPort("1.1.1.1:53")}; !slices.Equal(n.Servers, want) ||
		n.Link.Index != 24 || !slices.Equal(n.Link.Prefixes, []netip.Prefix{pfx("192.168.161.50/22")}) || !slices.Equal(n.LocalDomains, []string{"home.lan"}) {
		t.Errorf("network %+v", &n)
	}
	s.Health(context.Background())
	if r.fwd.sets != 0 {
		t.Error("replaced the network with nothing changed")
	}
	r.sys.edit(func() {
		l := *r.sys.lease
		l.DNS, l.Domain = []netip.Addr{addr("192.168.160.2")}, "new.lan"
		r.sys.lease = &l
		r.sys.addrs[tapGUID] = append(r.sys.addrs[tapGUID], windows.Address{Prefix: pfx("fe80::9/64"), Preferred: true}, windows.Address{Prefix: pfx("fe80::a/64")})
	})
	s.Health(context.Background())
	n = r.fwd.network()
	if !slices.Equal(n.Servers, []netip.AddrPort{netip.MustParseAddrPort("192.168.160.2:53")}) || !slices.Equal(n.LocalDomains, []string{"new.lan"}) ||
		!slices.Equal(n.Link.Prefixes, []netip.Prefix{pfx("192.168.161.50/22"), pfx("fe80::9/64")}) {
		t.Errorf("network after the lease changed %+v", &n)
	}
	s.Close()
	select {
	case <-r.fwd.done:
	default:
		t.Error("the forwarder outlived the session")
	}
	if got := r.sys.rules(); got != nil {
		t.Errorf("rules after closing %v", got)
	}
}

func TestNamesGoStraightToTheLANWithoutAForwarder(t *testing.T) {
	r := newRig(t)
	r.noFwd = dnsforward.ErrPortInUse
	s := r.connect(r.spec(plan.Full))
	if got := r.sys.rules(); !slices.Equal(got, []string{straight}) {
		t.Errorf("rules %v", got)
	}
	r.sys.edit(func() { l := *r.sys.lease; l.DNS = []netip.Addr{addr("192.168.160.2")}; r.sys.lease = &l })
	s.Health(context.Background())
	if got := r.sys.rules(); !slices.Equal(got, []string{"[.] -> [192.168.160.2]"}) {
		t.Errorf("rules after the lease changed %v", got)
	}
	s.Close()

	r = newRig(t)
	s = r.connect(r.spec(plan.Full))
	r.mu.Lock()
	r.noFwd = errors.New("no luck")
	r.mu.Unlock()
	r.fwd.stop(errors.New("socket broke"))
	r.eventually("direct rule", func() bool { return slices.Equal(r.sys.rules(), []string{straight}) })
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Errorf("health %+v", h)
	}
	s.Close()
	r.undoAll()
	if got := r.sys.rules(); got != nil {
		t.Errorf("rules after undo %v", got)
	}
}

func TestStoppedForwarderStartsAgainInPlace(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Full))
	for i := range 3 {
		old := r.forwarder()
		old.stop(errors.New("socket broke"))
		r.eventually("new forwarder", func() bool { return r.forwarder() != old })
		if got := r.sys.rules(); !slices.Equal(got, []string{"[.] -> [127.83.0.1]"}) || !slices.Equal(r.at, []netip.AddrPort{old.Addr()}) {
			t.Errorf("restart %d at %v, rules %v", i+1, r.at, got)
		}
	}
	last := r.forwarder()
	last.stop(errors.New("socket broke"))
	r.eventually("direct rule", func() bool { return slices.Equal(r.sys.rules(), []string{straight}) })
	if r.forwarder() != last {
		t.Error("restarted a forwarder that keeps stopping")
	}
	s.Close()
	r.settle()
	if got := r.sys.rules(); got != nil {
		t.Errorf("a late repeat brought back the rules %v", got)
	}
}

func TestRuleChangesAreRepeated(t *testing.T) {
	r := newRig(t)
	r.noFwd = dnsforward.ErrPortInUse
	s := r.connect(r.spec(plan.Full))
	r.sys.edit(func() { r.sys.routed = []string{"lost"} })
	r.settle()
	if got := r.sys.rules(); !slices.Equal(got, []string{straight}) {
		t.Errorf("rules %v", got)
	}
	r.mu.Lock()
	r.later = nil
	r.mu.Unlock()
	r.sys.edit(func() { l := *r.sys.lease; l.DNS = []netip.Addr{addr("192.168.160.2")}; r.sys.lease = &l })
	s.Health(context.Background())
	r.settle()
	if got := r.sys.rules(); !slices.Equal(got, []string{"[.] -> [192.168.160.2]"}) {
		t.Errorf("an older change was repeated over a newer one: %v", got)
	}
}

func TestSubnetModeHasNoForwarderAndFollowsTheLease(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Subnet))
	if r.fwd != nil {
		t.Error("subnet mode started the forwarder")
	}
	r.sys.edit(func() {
		l := *r.sys.lease
		l.DNS, l.Domain = []netip.Addr{addr("192.168.160.2")}, "new.lan"
		r.sys.lease = &l
	})
	s.Health(context.Background())
	if got := r.sys.rules(); !slices.Equal(got, []string{"[new.lan] -> [192.168.160.2]"}) {
		t.Errorf("rules %v", got)
	}
}

func TestFailedConnectReleasesDNS(t *testing.T) {
	for name, set := range map[string]func(*rig){
		"no lease":     func(r *rig) { r.sys.lease = nil },
		"route fails":  func(r *rig) { r.sys.onAdd = func(windows.Route) error { return errors.New("boom") } },
		"no handshake": func(r *rig) { r.plane.noShake = true },
	} {
		r := newRig(t)
		set(r)
		if _, err := r.b.Connect(context.Background(), r.spec(plan.Full)); err == nil || r.sys.onlyDNS {
			t.Errorf("%s: err %v, DNS still blocked %v", name, err, r.sys.onlyDNS)
		}
	}
}

func lookups(server string) []windows.Pass {
	f := windows.V4
	if addr(server).Is6() {
		f = windows.V6
	}
	return []windows.Pass{
		{Family: f, Protocol: windows.UDP, Remote: addr(server), RemotePort: 53},
		{Family: f, Protocol: windows.TCP, Remote: addr(server), RemotePort: 53},
	}
}

func TestFullModeWithoutLANDNSKeepsLocalDNS(t *testing.T) {
	r := newRig(t)
	r.sys.lease.DNS = nil
	r.sys.servers = map[string][]netip.Addr{ethGUID: {addr("172.20.10.1"), addr("fe80::1")}}
	s := r.connect(r.spec(plan.Full))
	wantOpen := func(servers ...string) {
		t.Helper()
		want := []windows.Pass{{Loopback: true}, {Adapter: tapGUID}}
		for _, sv := range servers {
			want = append(want, lookups(sv)...)
		}
		if len(r.sys.names) != 1 || !slices.Equal(r.sys.names[0], want) || r.sys.routed != nil {
			t.Fatalf("names open to %+v, want %+v; rules %v", r.sys.names, want, r.sys.routed)
		}
	}
	wantOpen("172.20.10.1", "fe80::1")
	r.sys.edit(func() { r.sys.servers[ethGUID] = []netip.Addr{addr("10.1.1.1")} })
	if h := s.Health(context.Background()); !h.LocalDNS {
		t.Error("local DNS not reported")
	}
	wantOpen("10.1.1.1")
	r.sys.edit(func() {
		r.sys.servers[ethGUID] = []netip.Addr{addr("10.2.2.2")}
		r.sys.dnsErr = errors.New("firewall service stopped")
	})
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Errorf("%s %s", h.State, h.Reason)
	}
	wantOpen("10.1.1.1")
	r.sys.edit(func() { r.sys.dnsErr = nil })
	s.Health(context.Background())
	wantOpen("10.2.2.2")
	r.sys.edit(func() { l := *r.sys.lease; l.DNS = []netip.Addr{addr("192.168.160.2")}; r.sys.lease = &l })
	if h := s.Health(context.Background()); h.LocalDNS || !r.sys.onlyDNS || !slices.Equal(r.sys.rules(), []string{"[.] -> [127.83.0.1]"}) {
		t.Errorf("after a DNS server arrived: local %v, blocked %v, rules %v", h.LocalDNS, r.sys.onlyDNS, r.sys.rules())
	}
	if want := []windows.Pass{{Loopback: true}, {Adapter: tapGUID}}; len(r.sys.names) != 1 || !slices.Equal(r.sys.names[0], want) {
		t.Errorf("names still open to %+v", r.sys.names)
	}
	if slices.Contains(r.sys.log, "unblock names") {
		t.Error("names were open while the block was replaced")
	}
}

func TestSubnetModeNeverReportsLocalDNS(t *testing.T) {
	r := newRig(t)
	r.sys.lease.DNS = nil
	s := r.connect(r.spec(plan.Subnet))
	if h := s.Health(context.Background()); h.LocalDNS {
		t.Error("subnet mode reported local DNS")
	}
}

func TestCancelStopsConnect(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.b.Connect(ctx, r.spec(plan.Full)); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

func TestHealthFollowsANewPhysicalNetwork(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Full))
	r.sys.edit(func() {
		r.sys.table = slices.DeleteFunc(r.sys.table, func(ro windows.Route) bool { return ro.Iface == ethGUID })
		r.sys.table = append(r.sys.table, windows.Route{Dest: pfx("0.0.0.0/0"), Iface: wifiGUID, Gateway: addr("10.1.1.1")})
	})
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected {
		t.Fatalf("health %+v", h)
	}
	if !r.has("203.0.113.9/32 {WIFI} 10.1.1.1") || !slices.Equal(r.plane.bound, []uint32{11, 12}) {
		t.Errorf("routes %v, bound %v", r.sys.routes(), r.plane.bound)
	}
	r.undoAll()
	if got := r.sys.routes(); !slices.Equal(got, []string{"0.0.0.0/0 {WIFI} 10.1.1.1"}) {
		t.Errorf("table %v", got)
	}
}

func TestHealthRestoresAMissingPin(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Full))
	pin := windows.Route{Dest: pfx("203.0.113.9/32"), Iface: ethGUID, Gateway: addr("172.20.10.1")}
	_, _ = r.sys.DeleteRoute(pin)
	s.Health(context.Background())
	if !r.has(show(pin)) || len(r.plane.bound) != 1 {
		t.Errorf("routes %v, bound %v", r.sys.routes(), r.plane.bound)
	}
}

func TestHealthRemovesARouteAddedWhileConnected(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Subnet))
	late := windows.Route{Dest: pfx("192.168.161.0/24"), Iface: ethGUID, Gateway: addr("172.20.10.2")}
	r.sys.edit(func() { r.sys.table = append(r.sys.table, late) })
	if h := s.Health(context.Background()); h.State != daemon.SessionConnected || r.has(show(late)) {
		t.Fatalf("health %+v, routes %v", h, r.sys.routes())
	}
	r.undoAll()
	if !r.has(show(late)) {
		t.Error("the removed route did not come back")
	}
}

func TestHealthStopsFightingOverARoute(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Subnet))
	before := len(r.j.Pending())
	late := windows.Route{Dest: pfx("192.168.161.0/24"), Iface: ethGUID, Gateway: addr("172.20.10.2")}
	var h daemon.Health
	checks := 0
	for ; h.State != daemon.SessionLost && checks < 10; checks++ {
		r.sys.edit(func() {
			r.sys.table = append(slices.DeleteFunc(r.sys.table, sameRoute(late)), late)
		})
		h = s.Health(context.Background())
	}
	if checks < 3 || !strings.Contains(h.Reason, "192.168.161.0/24") || !r.has(show(late)) {
		t.Fatalf("after %d checks: health %+v, routes %v", checks, h, r.sys.routes())
	}
	if n := len(r.j.Pending()) - before; n != 1 {
		t.Errorf("%d journal entries for one route", n)
	}
}

func TestHealthIsLostWhenACompetingRouteStays(t *testing.T) {
	late := windows.Route{Dest: pfx("192.168.161.0/24"), Iface: ethGUID, Gateway: addr("172.20.10.2")}
	for name, set := range map[string]func(*rig){
		"it cannot be deleted": func(r *rig) { r.sys.onDelete = func(windows.Route) error { return errors.New("boom") } },
		"no physical path": func(r *rig) {
			r.sys.table = slices.DeleteFunc(r.sys.table, func(ro windows.Route) bool { return ro.Dest.Bits() == 0 })
		},
		"unreadable table": func(r *rig) { r.sys.routesErr = errors.New("boom") },
	} {
		r := newRig(t)
		s := r.connect(r.spec(plan.Subnet))
		r.sys.edit(func() { r.sys.table = append(r.sys.table, late); set(r) })
		if h := s.Health(context.Background()); h.State != daemon.SessionLost || h.Reason == "" {
			t.Errorf("%s: health %+v", name, h)
		}
		if !r.has(show(late)) {
			t.Errorf("%s: route gone", name)
		}
	}
}

func TestHealthRestartsAStaleHandshake(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Subnet))
	r.plane.age = 4 * time.Minute
	s.Health(context.Background())
	if !slices.Equal(r.plane.bound, []uint32{11, 11}) {
		t.Errorf("bound %v, want a second handshake", r.plane.bound)
	}
}

func TestHealthStates(t *testing.T) {
	for name, tc := range map[string]struct {
		set    func(*rig)
		state  daemon.SessionState
		reason string
	}{
		"stale handshake": {func(r *rig) { r.plane.age = 4 * time.Minute }, daemon.SessionUnderlayDown, ""},
		"adapter removed": {func(r *rig) { r.sys.missing = true }, daemon.SessionLost, "missing"},
		"adapter failed":  {func(r *rig) { r.plane.err = errors.New("device gone") }, daemon.SessionLost, "device gone"},
		"new adapter":     {func(r *rig) { r.sys.adapter.GUID = "{NEW}" }, daemon.SessionLost, "replaced"},
		"lease gone":      {func(r *rig) { r.sys.lease = nil }, daemon.SessionLost, "no DHCP lease"},
		"huge renewal":    {func(r *rig) { l := *r.sys.lease; l.Subnet = pfx("192.0.0.0/8"); r.sys.lease = &l }, daemon.SessionLost, "192.0.0.0/8"},
		"address changed": {func(r *rig) { l := *r.sys.lease; l.Address = addr("192.168.161.51"); r.sys.lease = &l }, daemon.SessionLost, "address changed"},
		"route gone": {func(r *rig) {
			_, _ = r.sys.DeleteRoute(windows.Route{Dest: pfx("0.0.0.0/1"), Iface: tapGUID, Gateway: addr("192.168.160.1")})
		}, daemon.SessionLost, "0.0.0.0/1"},
		"offline": {func(r *rig) {
			r.sys.table = slices.DeleteFunc(r.sys.table, func(ro windows.Route) bool { return ro.Iface == ethGUID })
			r.plane.age = 4 * time.Minute
		}, daemon.SessionUnderlayDown, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			s := r.connect(r.spec(plan.Full))
			tc.set(r)
			if h := s.Health(context.Background()); h.State != tc.state || !strings.Contains(h.Reason, tc.reason) {
				t.Errorf("health %+v", h)
			}
		})
	}
}

func TestFullModeIPv6FollowsTheRouter(t *testing.T) {
	r := newRig(t)
	r.plane.router = addr("fe80::1")
	r.sys.addrs[tapGUID] = []windows.Address{
		{Prefix: pfx("fe80::9/64"), Preferred: true}, {Prefix: pfx("2001:db8::bad/64"), Preferred: true, Temporary: true}, {Prefix: pfx("2001:db8::9/64"), Preferred: true},
	}
	keep := r.sys.addrs[tapGUID]
	r.b.NewPlane = func(c windows.PlaneConfig) (windows.Plane, error) {
		r.sys.edit(func() { r.sys.addrs[tapGUID] = keep })
		r.plane.cfg = c
		return r.plane, nil
	}
	s := r.connect(r.spec(plan.Full))
	if !r.has("::/1 {TAP} fe80::1") || !r.has("8000::/1 {TAP} fe80::1") {
		t.Fatalf("routes %v", r.sys.routes())
	}
	r.plane.router = addr("fe80::2")
	if h := s.Health(context.Background()); h.IPv6 != "2001:db8::9" {
		t.Errorf("IPv6 %q", h.IPv6)
	}
	if r.has("::/1 {TAP} fe80::1") || !r.has("::/1 {TAP} fe80::2") {
		t.Errorf("routes %v", r.sys.routes())
	}
	journalled := func() (gateways []string) {
		for _, op := range r.j.Pending() {
			if strings.HasSuffix(op.Args["dest"], "::/1") {
				gateways = append(gateways, op.Args["gateway"])
			}
		}
		return gateways
	}
	if got := journalled(); !slices.Equal(got, []string{"fe80::2", "fe80::2"}) {
		t.Errorf("the journal has IPv6 defaults through %v", got)
	}
	r.plane.router = netip.Addr{}
	s.Health(context.Background())
	if r.has("::/1 {TAP} fe80::2") {
		t.Error("the IPv6 default outlived its router")
	}
	if got := journalled(); len(got) != 0 {
		t.Errorf("the journal still has IPv6 defaults through %v", got)
	}
}

func TestFullModeHoldsIPv6UntilTheRouterAppears(t *testing.T) {
	physical6 := windows.Route{Dest: pfx("::/0"), Iface: ethGUID, Gateway: addr("fe80::99")}
	allowSpec := func(r *rig, mode plan.Mode) daemon.Spec {
		sp := r.spec(mode)
		sp.LocalIPv6 = plan.AllowIPv6
		return sp
	}
	for name, tc := range map[string]struct {
		mode   plan.Mode
		native bool
		held   bool
	}{
		"full with IPv6 here":    {plan.Full, true, true},
		"full without IPv6 here": {plan.Full, false, false},
		"subnet":                 {plan.Subnet, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			if tc.native {
				r.sys.table = append(r.sys.table, physical6)
			}
			var routedWhileOpen bool
			r.sys.onAdd = func(ro windows.Route) error {
				routedWhileOpen = routedWhileOpen || !r.sys.held6.IsValid()
				return nil
			}
			s := r.connect(allowSpec(r, tc.mode))
			if r.sys.held6.IsValid() != tc.held || (tc.held && routedWhileOpen) {
				t.Fatalf("held %v, routes added before it %v", r.sys.held6, routedWhileOpen)
			}
			if !tc.held {
				return
			}
			s.Health(context.Background())
			if !r.sys.held6.IsValid() {
				t.Error("let go before the router had its time")
			}
			r.plane.router = addr("fe80::1")
			r.sys.edit(func() {
				r.sys.addrs[tapGUID] = append(r.sys.addrs[tapGUID], windows.Address{Prefix: pfx("2001:db8::9/64"), Preferred: true})
			})
			s.Health(context.Background())
			r.now = r.now.Add(time.Minute)
			s.Health(context.Background())
			if !r.sys.held6.IsValid() || !r.has("::/1 {TAP} fe80::1") {
				t.Errorf("held %v, routes %v", r.sys.held6, r.sys.routes())
			}
			r.plane.router = netip.Addr{}
			s.Health(context.Background())
			if r.sys.held6.IsValid() || r.has("::/1 {TAP} fe80::1") {
				t.Errorf("after the router left: held %v, routes %v", r.sys.held6, r.sys.routes())
			}
		})
	}
	r := newRig(t)
	r.sys.table = append(r.sys.table, physical6)
	s := r.connect(allowSpec(r, plan.Full))
	r.now = r.now.Add(6 * time.Second)
	s.Health(context.Background())
	if r.sys.held6.IsValid() {
		t.Error("allow mode kept local IPv6 blocked")
	}
	r = newRig(t)
	r.sys.table = append(r.sys.table, physical6)
	r.connect(allowSpec(r, plan.Full)).Close()
	if r.sys.held6.IsValid() {
		t.Error("closing left IPv6 blocked")
	}
}

func TestFullModeBlockLocalIPv6SteadyStateAndTransitions(t *testing.T) {
	r := newRig(t)
	r.sys.table = append(r.sys.table, windows.Route{Dest: pfx("::/0"), Iface: ethGUID, Gateway: addr("fe80::99")})
	sp := r.spec(plan.Full)
	sp.LocalIPv6 = plan.BlockIPv6
	sp.Conn.Endpoint = netip.MustParseAddrPort("[2001:db8:113::1]:51820")

	s := r.connect(sp)
	if r.sys.held6 != addr("2001:db8:113::1") {
		t.Fatalf("expected steady-state block exempting IPv6 endpoint, got %v", r.sys.held6)
	}
	r.now = r.now.Add(10 * time.Minute)
	s.Health(context.Background())
	if r.sys.held6 != addr("2001:db8:113::1") {
		t.Fatalf("block dropped after wait without home LAN IPv6: %v", r.sys.held6)
	}

	r.plane.router = addr("fe80::1")
	r.sys.edit(func() {
		r.sys.addrs[tapGUID] = append(r.sys.addrs[tapGUID], windows.Address{Prefix: pfx("2001:db8::9/64"), Preferred: true})
	})
	s.Health(context.Background())
	if r.sys.held6 != addr("2001:db8:113::1") || !r.has("::/1 {TAP} fe80::1") || !r.has("8000::/1 {TAP} fe80::1") {
		t.Fatalf("want home LAN IPv6 beside the block: held=%v routes=%v", r.sys.held6, r.sys.routes())
	}

	r.plane.router = netip.Addr{}
	r.sys.edit(func() { r.sys.log = nil })
	s.Health(context.Background())
	if r.sys.held6 != addr("2001:db8:113::1") || r.has("::/1 {TAP} fe80::1") {
		t.Fatalf("home LAN IPv6 disappeared: held=%v routes=%v", r.sys.held6, r.sys.routes())
	}
	if slices.Contains(r.sys.log, "unblock6") {
		t.Fatalf("local IPv6 was open meanwhile: %v", r.sys.log)
	}

	s.Close()
	if r.sys.held6.IsValid() {
		t.Fatal("closing left local IPv6 blocked")
	}

	r = newRig(t)
	sp = r.spec(plan.Full)
	sp.LocalIPv6 = plan.BlockIPv6
	s = r.connect(sp)
	if !r.sys.held6.IsValid() {
		t.Fatal("block did not engage without a physical IPv6 route at connect")
	}
	s.Close()

	r = newRig(t)
	r.sys.table = append(r.sys.table, windows.Route{Dest: pfx("::/0"), Iface: ethGUID, Gateway: addr("fe80::99")})
	sp = r.spec(plan.Subnet)
	sp.LocalIPv6 = plan.BlockIPv6
	s = r.connect(sp)
	if r.sys.held6.IsValid() {
		t.Fatal("subnet mode blocked local IPv6")
	}
	s.Close()
}

func TestHealthIsLostWhenLocalIPv6CannotBeBlocked(t *testing.T) {
	r := newRig(t)
	sp := r.spec(plan.Full)
	sp.LocalIPv6 = plan.AllowIPv6
	s := r.connect(sp)
	if r.sys.held6.IsValid() {
		t.Fatal("setup: local IPv6 is allowed, yet blocked")
	}
	r.sys.block6Err = errors.New("firewall service stopped")
	r.plane.router = addr("fe80::1")
	r.sys.edit(func() {
		r.sys.addrs[tapGUID] = append(r.sys.addrs[tapGUID], windows.Address{Prefix: pfx("2001:db8::9/64"), Preferred: true})
	})
	if h := s.Health(t.Context()); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "local IPv6") {
		t.Fatalf("%s %q with local IPv6 open beside the home LAN's", h.State, h.Reason)
	}
}

func TestIPv6StaysInTheTunnelWhileOurAddressCannotBeRead(t *testing.T) {
	r := newRig(t)
	sp := r.spec(plan.Full)
	sp.LocalIPv6 = plan.AllowIPv6
	s := r.connect(sp)
	r.plane.router = addr("fe80::1")
	r.sys.edit(func() {
		r.sys.addrs[tapGUID] = append(r.sys.addrs[tapGUID], windows.Address{Prefix: pfx("2001:db8::9/64"), Preferred: true})
	})
	s.Health(t.Context())
	r.sys.edit(func() { r.sys.addrsErr = errors.New("busy") })
	h := s.Health(t.Context())
	if h.State != daemon.SessionConnected || !r.sys.held6.IsValid() || !r.has("::/1 {TAP} fe80::1") || h.IPv6 != "2001:db8::9" {
		t.Fatalf("%+v, held %v, routes %v", h, r.sys.held6, r.sys.routes())
	}
}

func TestAnIPv6RouteThatFailsKeepsTheBlockAndTheSession(t *testing.T) {
	r := newRig(t)
	sp := r.spec(plan.Full)
	sp.LocalIPv6 = plan.AllowIPv6
	s := r.connect(sp)
	r.sys.onAdd = func(windows.Route) error { return errors.New("refused") }
	r.plane.router = addr("fe80::1")
	r.sys.edit(func() {
		r.sys.addrs[tapGUID] = append(r.sys.addrs[tapGUID], windows.Address{Prefix: pfx("2001:db8::9/64"), Preferred: true})
	})
	if h := s.Health(t.Context()); h.State != daemon.SessionConnected || !r.sys.held6.IsValid() {
		t.Fatalf("%s %q, held %v", h.State, h.Reason, r.sys.held6)
	}
}

func TestSubnetIPv6RoutesWaitForARouter(t *testing.T) {
	r := newRig(t)
	s := r.connect(r.spec(plan.Subnet, "fd12::/48"))
	if h := s.Health(context.Background()); !slices.Equal(h.PendingRoutes, []netip.Prefix{pfx("fd12::/48")}) {
		t.Fatalf("health %+v", h)
	}
	r.plane.router = addr("fe80::1")
	r.sys.edit(func() {
		r.sys.addrs[tapGUID] = append(r.sys.addrs[tapGUID], windows.Address{Prefix: pfx("fd12::9/64"), Preferred: true})
	})
	if h := s.Health(context.Background()); len(h.PendingRoutes) != 0 || !r.has("fd12::/48 {TAP} fe80::1") {
		t.Errorf("health %+v routes %v", h, r.sys.routes())
	}
}

func TestUndoRejectsBadOps(t *testing.T) {
	r := newRig(t)
	for _, op := range []journal.Op{
		{Kind: "feth"}, {Kind: "adapter"}, {Kind: "route", Args: map[string]string{"dest": "10.0.0.0/8"}},
		{Kind: "route", Args: map[string]string{"dest": "x", "interface": ethGUID, "metric": "0"}},
		{Kind: "shadow", Args: map[string]string{"dest": "10.0.0.0/8", "interface": ethGUID, "metric": "0", "gateway": "x"}},
		{Kind: "route", Args: map[string]string{"dest": "10.0.0.0/8", "interface": ethGUID}},
	} {
		if err := r.b.Undo(context.Background(), op); err == nil {
			t.Errorf("%+v accepted", op)
		}
	}
	if len(r.sys.log) != 0 {
		t.Errorf("changed the system: %v", r.sys.log)
	}
}

func TestUnderlayIgnoresTheTunnel(t *testing.T) {
	s := newSystem()
	s.table = append(s.table, windows.Route{Dest: pfx("0.0.0.0/0"), Iface: tapGUID, Gateway: addr("192.168.160.1")},
		windows.Route{Dest: pfx("0.0.0.0/0"), Iface: wifiGUID, Gateway: addr("10.1.1.1"), Metric: 10, IfaceMetric: 25})
	s.addrs[tapGUID] = []windows.Address{{Prefix: pfx("192.168.161.50/22"), Preferred: true}}
	s.addrs[wifiGUID] = []windows.Address{{Prefix: pfx("10.1.1.5/24"), Preferred: true}}
	if u := windows.UnderlayOf(s); u.Interface != ethGUID || u.Gateway != addr("172.20.10.1") || u.Source != addr("172.20.10.4") {
		t.Errorf("underlay %+v", u)
	}
	s.table = nil
	if u := windows.UnderlayOf(s); u != (daemon.Underlay{}) {
		t.Errorf("offline underlay %+v", u)
	}
}

func TestHealthReportsBridgeLatency(t *testing.T) {
	r := newRig(t)
	r.plane.rtt = 14 * time.Millisecond
	s := r.connect(r.spec(plan.Full))
	if h := s.Health(context.Background()); h.Latency == nil || *h.Latency != 14*time.Millisecond {
		t.Fatalf("latency %v", h.Latency)
	}
	r.plane.pingErr = context.DeadlineExceeded
	if h := s.Health(context.Background()); h.Latency != nil {
		t.Fatalf("expected nil latency on ping error, got %v", *h.Latency)
	}
	r.plane.pingErr = nil
	r.plane.noShake = true
	if h := s.Health(context.Background()); h.State != daemon.SessionUnderlayDown || h.Latency != nil {
		t.Fatalf("expected nil latency when underlay down, got %+v", h)
	}
}

func TestConnectRefusesALeaseOutsideTheReportedSubnets(t *testing.T) {
	r := newRig(t)
	spec := r.spec(plan.Full)
	spec.LANs = []netip.Prefix{pfx("10.0.0.0/24")}
	_, err := r.b.Connect(context.Background(), spec)
	var outside *plan.OutsideLANsError
	if !errors.As(err, &outside) || r.plane.stopped == 0 {
		t.Fatalf("err %v, plane stopped %d", err, r.plane.stopped)
	}
	r.undoAll()
	if routes := r.sys.routes(); len(r.j.Pending()) != 0 || slices.ContainsFunc(routes, func(s string) bool { return strings.Contains(s, "192.168.160.") && strings.Contains(s, tapGUID) }) {
		t.Fatalf("pending %v, routes %v", r.j.Pending(), routes)
	}
}

func TestARenewalOutsideTheReportedSubnetsLosesTheSession(t *testing.T) {
	r := newRig(t)
	spec := r.spec(plan.Full)
	spec.LANs = []netip.Prefix{pfx("192.168.160.0/22")}
	s := r.connect(spec)
	r.sys.lease.Subnet = pfx("192.168.160.0/20")
	if h := s.Health(context.Background()); h.State != daemon.SessionLost || !strings.Contains(h.Reason, "192.168.160.0/20") {
		t.Fatalf("%+v", h)
	}
}
