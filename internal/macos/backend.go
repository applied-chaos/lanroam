package macos

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

const (
	hostIface = "feth100"
	peerIface = "feth101"
	dnsKey    = "State:/Network/Service/lanroam/DNS"

	// Sessions rekey every 120s while keepalives flow.
	handshakeStaleAfter = 180 * time.Second
)

// Runner runs a system command, returning its combined output.
type Runner interface {
	Run(ctx context.Context, stdin, name string, args ...string) (string, error)
}

// CommandError is a failed system command with what it printed.
type CommandError struct {
	Cmd    string
	Output string
	Err    error
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("%s: %v: %s", e.Cmd, e.Err, strings.TrimSpace(e.Output))
}

func (e *CommandError) Unwrap() error { return e.Err }

type execRunner struct{}

func (execRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), &CommandError{Cmd: strings.Join(append([]string{name}, args...), " "), Output: string(out), Err: err}
	}
	return string(out), nil
}

// Backend is the macOS daemon.OS. Zero fields get production defaults from New.
type Backend struct {
	Runner   Runner
	NewPlane func(PlaneConfig) (Plane, error)
	Sleep    func(context.Context, time.Duration) error
	Log      *slog.Logger
}

// New returns the production backend.
func New() *Backend {
	return &Backend{
		Runner:   execRunner{},
		NewPlane: NewPlane,
		Sleep:    clock.Sleep,
	}
}

func (b *Backend) log() *slog.Logger {
	if b.Log != nil {
		return b.Log
	}
	return slog.Default()
}

// opKind is a journal op kind; each has the Args that undo it.
type opKind string

const (
	opFeth   opKind = "feth"   // name
	opRoute  opKind = "route"  // dest, and gateway or interface
	opShadow opKind = "shadow" // a removed route to restore
	opRoute6 opKind = "route6" // dest, gateway
	opBlock6 opKind = "block6" // dest
	opDNS    opKind = "dns"    // key
	opDHCP   opKind = "dhcp"   // interface
)

const (
	cmdIfconfig = "/sbin/ifconfig"
	cmdIpconfig = "/usr/sbin/ipconfig"
	cmdRoute    = "/sbin/route"
	cmdNetstat  = "/usr/sbin/netstat"
	cmdNdp      = "/usr/sbin/ndp"
	cmdScutil   = "/usr/sbin/scutil"
)

type command struct {
	stdin string
	name  string
	args  []string
}

// hop is where a route goes: a gateway, or failing that an interface.
type hop struct {
	gateway netip.Addr
	iface   string
}

func (h hop) args() []string {
	if h.gateway.IsValid() {
		return []string{h.gateway.String()}
	}
	return []string{"-interface", h.iface}
}

// undoOp is a journal op parsed and validated, ready to turn into a command.
type undoOp struct {
	kind  opKind
	name  string       // feth, dhcp interface or dns key
	dest  netip.Prefix // route
	dest6 string       // route6
	gw6   string       // route6 gateway, an address that may carry a zone
	hop   hop          // route, route6 gateway
}

func decodeOp(op journal.Op) (undoOp, error) {
	a := op.Args
	u := undoOp{kind: opKind(op.Kind)}
	var err error
	switch u.kind {
	case opFeth:
		u.name, err = need(a, "name")
	case opDNS:
		u.name, err = need(a, "key")
	case opDHCP:
		u.name, err = need(a, "interface")
	case opRoute, opShadow:
		if u.dest, err = netip.ParsePrefix(a["dest"]); err != nil {
			return u, fmt.Errorf("journal %s dest %q: %w", u.kind, a["dest"], err)
		}
		if gw := a["gateway"]; gw != "" {
			u.hop.gateway, err = netip.ParseAddr(gw)
		} else {
			u.hop.iface, err = need(a, "interface")
		}
	case opRoute6:
		if _, err = netip.ParsePrefix(a["dest"]); err != nil {
			return u, fmt.Errorf("journal route6 dest %q: %w", a["dest"], err)
		}
		u.dest6 = a["dest"]
		u.gw6, err = need(a, "gateway")
	case opBlock6:
		if _, err = netip.ParsePrefix(a["dest"]); err != nil {
			return u, fmt.Errorf("journal block6 dest %q: %w", a["dest"], err)
		}
		u.dest6 = a["dest"]
	default:
		err = fmt.Errorf("unknown journal op %q", op.Kind)
	}
	return u, err
}

func need(a map[string]string, k string) (string, error) {
	if a[k] == "" {
		return "", fmt.Errorf("journal op lacks %q", k)
	}
	return a[k], nil
}

func (u undoOp) command() command {
	switch u.kind {
	case opFeth:
		return command{name: cmdIfconfig, args: []string{u.name, "destroy"}}
	case opRoute:
		return command{name: cmdRoute, args: append([]string{"-n", "delete", "-net", u.dest.String()}, u.hop.args()...)}
	case opShadow:
		return command{name: cmdRoute, args: append([]string{"-n", "add", "-net", u.dest.String()}, u.hop.args()...)}
	case opRoute6:
		return command{name: cmdRoute, args: []string{"-n", "delete", "-inet6", u.dest6, u.gw6}}
	case opBlock6:
		return command{name: cmdRoute, args: []string{"-n", "delete", "-inet6", u.dest6, "::1"}}
	case opDNS:
		return command{name: cmdScutil, stdin: "remove " + u.name + "\n"}
	case opDHCP:
		return command{name: cmdIpconfig, args: []string{"set", u.name, "NONE"}}
	}
	panic("unreachable: decodeOp rejects unknown kinds")
}

// goneText is what each kind's tool prints when the thing an undo removes no longer exists.
// route prints "bad address" when the interface or zone it names has been destroyed.
var goneText = map[opKind][]string{
	opFeth: {"does not exist"}, opDHCP: {"does not exist"}, opDNS: {"No such key"},
	opRoute: {"not in table", "bad address"}, opRoute6: {"not in table", "bad address"},
	opBlock6: {"not in table", "bad address"},
	opShadow: {"File exists", "bad address", "Network is unreachable"},
}

// Undo reverses one journalled change. Changes that are already gone are not errors, so replay can be retried.
func (b *Backend) Undo(ctx context.Context, op journal.Op) error {
	u, err := decodeOp(op)
	if err != nil {
		return err
	}
	c := u.command()
	out, err := b.Runner.Run(ctx, c.stdin, c.name, c.args...)
	if err != nil && !slices.ContainsFunc(goneText[u.kind], func(g string) bool { return strings.Contains(out, g) }) {
		return err
	}
	return nil
}

// Connect brings a Network up: feth pair, data plane, DHCP, routes, DNS and IPv6.
func (b *Backend) Connect(ctx context.Context, spec daemon.Spec) (daemon.Session, error) {
	s := newSession(b, spec)
	if err := s.establish(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

type session struct {
	b      *Backend
	spec   daemon.Spec
	cfg    PlaneConfig
	mtu    int
	plane  Plane
	lease  plan.Lease
	routes []plan.Route // routes we added
	pins   []plan.Route // endpoint routes via the physical gateway
	pinned netip.Addr   // gateway the endpoint is pinned to
	v6     struct {
		addr     string
		routes   bool
		routeIDs []uint64
		pinGW    string // physical IPv6 router the endpoint is pinned to
		router   string // LAN IPv6 router the defaults go through
		prefixes []netip.Prefix
		subnetGW string // LAN IPv6 router the prefixes go through; "" while they wait for one
		blockIDs map[netip.Prefix]uint64
	}
}

func newSession(b *Backend, spec daemon.Spec) *session {
	c := spec.Conn
	return &session{b: b, spec: spec, mtu: c.MTU - vxlan.Overhead, cfg: PlaneConfig{
		FrameInterface: peerIface, Endpoint: c.Endpoint, Local: c.Device, Remote: c.Bridge,
		PrivateKey: c.PrivateKey.String(), PeerPublicKey: c.BridgeKey.String(), PresharedKey: c.PSK.String(), Keepalive: c.Keepalive,
		MAC: vxlan.MAC(spec.MACSeed),
	}}
}

func (s *session) run(ctx context.Context, c command) (string, error) {
	return s.b.Runner.Run(ctx, c.stdin, c.name, c.args...)
}

func (s *session) tool(ctx context.Context, name string, args ...string) (string, error) {
	return s.b.Runner.Run(ctx, "", name, args...)
}

// apply journals the change before making it, so a crash in between still gets undone.
func (s *session) apply(ctx context.Context, op journal.Op, do command) error {
	_, err := s.applyOut(ctx, op, do)
	return err
}

func (s *session) applyOut(ctx context.Context, op journal.Op, do command) (string, error) {
	_, out, err := s.applyID(ctx, op, do)
	return out, err
}

func (s *session) applyID(ctx context.Context, op journal.Op, do command) (uint64, string, error) {
	op.Network = s.spec.Network
	id, err := s.spec.Journal.Record(op)
	if err != nil {
		return 0, "", err
	}
	out, err := s.run(ctx, do)
	return id, out, err
}

func (s *session) establish(ctx context.Context) error {
	s.spec.Report("starting the tunnel")
	existing, err := s.tool(ctx, cmdIfconfig, "-l")
	if err != nil {
		return err
	}
	for _, name := range []string{hostIface, peerIface} {
		if slices.Contains(strings.Fields(existing), name) {
			return fmt.Errorf("interface %s already exists and was not created by lanroam; remove it first", name)
		}
		if err := s.apply(ctx, journal.Op{Kind: string(opFeth), Args: map[string]string{"name": name}}, command{name: cmdIfconfig, args: []string{name, "create"}}); err != nil {
			return err
		}
	}
	mtu := fmt.Sprint(s.mtu)
	for _, args := range [][]string{
		{hostIface, "peer", peerIface},
		{hostIface, "lladdr", s.cfg.MAC.String(), "mtu", mtu, "up"},
		{peerIface, "mtu", mtu, "up"},
	} {
		if _, err := s.tool(ctx, cmdIfconfig, args...); err != nil {
			return err
		}
	}
	s.b.log().Info("interface configured", "iface", hostIface, "mtu", s.mtu, "endpoint", s.cfg.Endpoint)

	pl, err := s.b.NewPlane(s.cfg)
	if err != nil {
		return err
	}
	s.plane = pl
	if err := pl.Start(); err != nil {
		return err
	}
	s.spec.Report("waiting for the WireGuard handshake")
	if err := s.waitFor(ctx, 10, func() bool { _, ok := pl.HandshakeAge(); return ok }); err != nil {
		return fmt.Errorf("%w within 10s: %w", daemon.ErrNoHandshake, err)
	}

	s.spec.Report("getting an address from the home LAN")
	if err := s.apply(ctx, journal.Op{Kind: string(opDHCP), Args: map[string]string{"interface": hostIface}}, command{name: cmdIpconfig, args: []string{"set", hostIface, "DHCP"}}); err != nil {
		return err
	}
	if err := s.waitFor(ctx, 30, func() bool { l, ok := s.currentLease(ctx); s.lease = l; return ok }); err != nil {
		return fmt.Errorf("no DHCP lease from the LAN within 30s: %w", err)
	}
	s.b.log().Info("DHCP lease acquired", "address", s.lease.Address, "router", s.lease.Router)

	s.spec.Report("setting up routes and DNS")
	out, err := s.tool(ctx, cmdNetstat, "-rn", "-f", "inet")
	if err != nil {
		return err
	}
	table := plan.ParseRoutes(out)
	gateway := plan.PhysicalGateway(table)
	p, err := plan.Make(plan.Input{
		Mode: s.spec.Mode, Routes: s.spec.Routes, Lease: s.lease, HostInterface: hostIface,
		Endpoints: []netip.Addr{s.cfg.Endpoint.Addr()}, PhysicalGateway: gateway,
	})
	if err != nil {
		return err
	}
	for _, r := range p.Pins {
		if err := s.addRoute(ctx, r); err != nil {
			return err
		}
	}
	s.pins = p.Pins
	if err := s.shadow(ctx, table, gateway); err != nil {
		return err
	}
	for _, r := range p.Routes {
		if err := s.addRoute(ctx, r); err != nil {
			return err
		}
	}
	s.routes = p.Routes
	s.v6.prefixes = p.IPv6
	if p.DNS != nil {
		if err := s.apply(ctx, journal.Op{Kind: string(opDNS), Args: map[string]string{"key": dnsKey}}, command{name: cmdScutil, stdin: p.DNS.Scutil(dnsKey)}); err != nil {
			return err
		}
	}
	s.pinned = gateway
	return s.establishIPv6(ctx)
}

// waitFor polls once a second, up to tries times.
func (s *session) waitFor(ctx context.Context, tries int, ok func() bool) error {
	for range tries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ok() {
			return nil
		}
		if err := s.b.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
	return errors.New("timed out")
}

func (s *session) currentLease(ctx context.Context) (plan.Lease, bool) {
	out, err := s.tool(ctx, cmdIpconfig, "getpacket", hostIface)
	if err != nil {
		return plan.Lease{}, false
	}
	return plan.ParseLease(out)
}

// shadow removes routes that would pull home LAN traffic onto the physical network.
func (s *session) shadow(ctx context.Context, table []plan.SystemRoute, gateway netip.Addr) error {
	keep := []netip.Addr{s.cfg.Endpoint.Addr()}
	if gateway.IsValid() {
		keep = append(keep, gateway)
	}
	for _, sh := range plan.Shadow(s.lease.Subnet, hostIface, keep, table) {
		if sh.Interface == "lo0" {
			continue
		}
		h := hop{gateway: sh.Gateway}
		args := map[string]string{"dest": sh.Dest.String()}
		if sh.Gateway.IsValid() {
			args["gateway"] = sh.Gateway.String()
		} else {
			args["interface"] = sh.Interface
			h.iface = sh.Interface
		}
		op := journal.Op{Kind: string(opShadow), Args: args}
		if err := s.apply(ctx, op, command{name: cmdRoute, args: append([]string{"-n", "delete", "-net", args["dest"]}, h.args()...)}); err != nil {
			return fmt.Errorf("shadow %s: %w", sh.Dest, err)
		}
	}
	return nil
}

func (s *session) addRoute(ctx context.Context, r plan.Route) error {
	h := hop{gateway: r.Via.Gateway}
	args := map[string]string{"dest": r.Dest.String()}
	expect := "interface: " + r.Via.Interface
	if r.Via.Gateway.IsValid() {
		args["gateway"] = r.Via.Gateway.String()
		expect = "gateway: " + args["gateway"]
	} else {
		args["interface"] = r.Via.Interface
		h.iface = r.Via.Interface
	}
	out, err := s.applyOut(ctx, journal.Op{Kind: string(opRoute), Args: args}, command{name: cmdRoute, args: append([]string{"-n", "add", "-net", args["dest"]}, h.args()...)})
	if err != nil && strings.Contains(out, "File exists") {
		// The kernel already added the connected subnet route for the feth.
		got, gerr := s.tool(ctx, cmdRoute, "-n", "get", r.Dest.Addr().String())
		if gerr == nil && strings.Contains(got, expect) {
			return nil
		}
	}
	return err
}

func (s *session) blockLocalIPv6() bool {
	return s.spec.Mode == plan.Full && s.spec.LocalIPv6 != plan.AllowIPv6
}

func (s *session) installBlock6(ctx context.Context) error {
	if !s.blockLocalIPv6() || len(s.v6.blockIDs) == len(plan.IPv6BlockPrefixes) {
		return nil
	}
	if s.cfg.Endpoint.Addr().Is6() && s.v6.pinGW == "" {
		rs, _ := s.tool(ctx, cmdNdp, "-rn")
		if err := s.pinEndpoint6(ctx, rs); err != nil {
			s.b.log().Warn("cannot pin IPv6 bridge endpoint; skipping local IPv6 block", "err", err)
			return nil
		}
	}
	if s.v6.blockIDs == nil {
		s.v6.blockIDs = make(map[netip.Prefix]uint64, len(plan.IPv6BlockPrefixes))
	}
	for _, p := range plan.IPv6BlockPrefixes {
		if _, ok := s.v6.blockIDs[p]; ok {
			continue
		}
		op := journal.Op{Kind: string(opBlock6), Args: map[string]string{"dest": p.String()}}
		id, out, err := s.applyID(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", p.String(), "::1", "-reject"}})
		if err != nil && !strings.Contains(out, "File exists") {
			return err
		}
		s.v6.blockIDs[p] = id
	}
	return nil
}

func (s *session) removeBlock6(ctx context.Context) {
	for _, p := range plan.IPv6BlockPrefixes {
		id, ok := s.v6.blockIDs[p]
		if !ok {
			continue
		}
		out, err := s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", p.String(), "::1")
		if err == nil || slices.ContainsFunc(goneText[opBlock6], func(g string) bool { return strings.Contains(out, g) }) {
			_ = s.spec.Journal.Complete(id)
			delete(s.v6.blockIDs, p)
		}
	}
}

func (s *session) removeDefault6(ctx context.Context) {
	if !s.v6.routes {
		return
	}
	for _, r := range plan.IPv6Default {
		_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", r.Dest, s.v6.router)
	}
	for _, id := range s.v6.routeIDs {
		_ = s.spec.Journal.Complete(id)
	}
	s.v6.routes, s.v6.router, s.v6.routeIDs = false, "", nil
}

func (s *session) establishIPv6(ctx context.Context) error {
	s.spec.Report("waiting for IPv6")
	if err := s.installBlock6(ctx); err != nil {
		return err
	}
	if _, err := s.tool(ctx, cmdIpconfig, "set", hostIface, "AUTOMATIC-V6"); err != nil {
		return err
	}
	var routeErr error
	err := s.waitFor(ctx, 10, func() bool {
		var done bool
		done, routeErr = s.routeIPv6(ctx)
		return done || routeErr != nil
	})
	if routeErr != nil {
		return routeErr
	}
	if err != nil {
		if s.blockLocalIPv6() {
			s.b.log().Info("no public IPv6 on LAN yet; blocking local IPv6")
		} else {
			s.b.log().Info("no public IPv6 on LAN yet; IPv6 internet stays on local network")
		}
		out, _ := s.tool(ctx, cmdIfconfig, hostIface)
		s.v6.addr = plan.ULAIPv6(out)
	}
	return s.routeSubnet6(ctx)
}

// lanRouter6 is the LAN router that advertised the prefix holding addr, scoped, or "", and the `ndp -rn` output.
// Thread border routers also send RAs; only the router that owns our prefix is a real gateway.
func (s *session) lanRouter6(ctx context.Context, addr string) (string, string) {
	rs, _ := s.tool(ctx, cmdNdp, "-rn")
	ps, _ := s.tool(ctx, cmdNdp, "-pn")
	defaults := strings.Join(plan.NDPRouters(rs, hostIface), " ")
	for _, a := range plan.NDPAdvertisers(ps, addr, hostIface) {
		if strings.Contains(defaults, a) {
			return a, rs
		}
	}
	return "", rs
}

// routeSubnet6 sends the Subnet-mode IPv6 prefixes through the LAN's IPv6 router, following it when it changes and
// withdrawing them when ndp stops listing it.
func (s *session) routeSubnet6(ctx context.Context) error {
	if len(s.v6.prefixes) == 0 {
		return nil
	}
	out, _ := s.tool(ctx, cmdIfconfig, hostIface)
	addr := plan.GlobalIPv6(out)
	if addr == "" {
		addr = plan.ULAIPv6(out)
	}
	var router, rs string
	if addr != "" {
		router, rs = s.lanRouter6(ctx, addr)
	}
	if router == s.v6.subnetGW {
		return nil
	}
	if ep := s.cfg.Endpoint.Addr(); router != "" && s.v6.pinGW == "" && slices.ContainsFunc(s.v6.prefixes, func(p netip.Prefix) bool { return p.Contains(ep) }) {
		if err := s.pinEndpoint6(ctx, rs); err != nil {
			s.b.log().Warn("IPv6 routes waiting", "err", err)
			return nil
		}
	}
	for _, p := range s.v6.prefixes {
		if s.v6.subnetGW != "" {
			_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", p.String(), s.v6.subnetGW)
		}
		if router == "" {
			continue
		}
		op := journal.Op{Kind: string(opRoute6), Args: map[string]string{"dest": p.String(), "gateway": router}}
		if err := s.apply(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", p.String(), router}}); err != nil {
			return err
		}
	}
	if router == "" {
		s.b.log().Info("IPv6 router gone; IPv6 routes pending", "router", s.v6.subnetGW)
	} else {
		s.b.log().Info("IPv6 routes installed", "router", router)
	}
	s.v6.subnetGW = router
	return nil
}

// routeIPv6 reports whether a public address was found, installing the IPv6 default in Full mode when its router is known.
func (s *session) routeIPv6(ctx context.Context) (bool, error) {
	out, _ := s.tool(ctx, cmdIfconfig, hostIface)
	addr := plan.GlobalIPv6(out)
	if addr == "" {
		return false, nil
	}
	s.v6.addr = addr
	router, rs := s.lanRouter6(ctx, addr)
	if router == "" {
		s.b.log().Info("IPv6 address has no default router; home IPv6 is LAN-only", "address", addr)
		return true, nil
	}
	if s.spec.Mode == plan.Full {
		if !s.v6.routes || s.v6.router != router {
			if s.v6.pinGW == "" {
				if err := s.pinEndpoint6(ctx, rs); err != nil {
					s.b.log().Warn("IPv6 internet stays on local network", "err", err)
					return true, nil
				}
			}
			if s.v6.routes {
				s.removeDefault6(ctx)
			}
			var ids []uint64
			for _, r := range plan.IPv6Default {
				op := journal.Op{Kind: string(opRoute6), Args: map[string]string{"dest": r.Dest, "gateway": router}}
				id, _, err := s.applyID(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", r.Dest, router}})
				if err != nil {
					return false, err
				}
				ids = append(ids, id)
			}
			s.v6.routes, s.v6.router, s.v6.routeIDs = true, router, ids
		}
		s.removeBlock6(ctx)
	}
	return true, nil
}

// syncIPv6 keeps Full-mode IPv6 defaults and local IPv6 blocking aligned as home LAN IPv6 appears or disappears.
func (s *session) syncIPv6(ctx context.Context) {
	if s.spec.Mode != plan.Full {
		if plan.GlobalIPv6("inet6 "+s.v6.addr) == "" {
			_, _ = s.routeIPv6(ctx)
		}
		return
	}
	out, _ := s.tool(ctx, cmdIfconfig, hostIface)
	addr := plan.GlobalIPv6(out)
	if addr != "" {
		if router, _ := s.lanRouter6(ctx, addr); router != "" {
			_, _ = s.routeIPv6(ctx)
			return
		}
		s.v6.addr = addr
	} else {
		s.v6.addr = plan.ULAIPv6(out)
	}
	// Block before removing stale home defaults so local IPv6 cannot leak in between.
	_ = s.installBlock6(ctx)
	s.removeDefault6(ctx)
}

// pinEndpoint6 keeps an IPv6 Bridge endpoint on the physical network, which the IPv6 default routes would otherwise swallow.
func (s *session) pinEndpoint6(ctx context.Context, routers string) error {
	ep := s.cfg.Endpoint.Addr()
	if !ep.Is6() || ep.IsLoopback() || ep.IsLinkLocalUnicast() {
		return nil
	}
	gw := plan.PhysicalRouter(routers)
	if gw == "" {
		return fmt.Errorf("no physical IPv6 router to pin the bridge endpoint %s to", ep)
	}
	dest := netip.PrefixFrom(ep, 128).String()
	op := journal.Op{Kind: string(opRoute6), Args: map[string]string{"dest": dest, "gateway": gw}}
	if err := s.apply(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", dest, gw}}); err != nil {
		return err
	}
	s.v6.pinGW = gw
	return nil
}

// repin6 moves the IPv6 endpoint pin when the physical IPv6 router changes.
func (s *session) repin6(ctx context.Context) {
	if s.v6.pinGW == "" {
		return
	}
	routers, _ := s.tool(ctx, cmdNdp, "-rn")
	gw := plan.PhysicalRouter(routers)
	if gw == "" || gw == s.v6.pinGW {
		return
	}
	s.b.log().Info("physical IPv6 router changed; re-pinning", "from", s.v6.pinGW, "to", gw)
	_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-inet6", netip.PrefixFrom(s.cfg.Endpoint.Addr(), 128).String(), s.v6.pinGW)
	s.v6.pinGW = ""
	_ = s.pinEndpoint6(ctx, routers)
}

// Health checks the session and repairs what it can: it re-pins the endpoint after a gateway change and rebinds the socket after an address change.
func (s *session) Health(ctx context.Context) daemon.Health {
	h := daemon.Health{State: daemon.SessionConnected, IPv6: s.v6.addr, Routes: s.installedRoutes()}
	h.RxBytes, h.TxBytes = s.plane.Stats()
	routes := s.routeTable(ctx)
	if s.repin(ctx, routes) {
		routes = s.routeTable(ctx)
	}
	s.repin6(ctx)
	if s.plane.SourceAddressStale() {
		s.b.log().Info("local address changed; reconnecting WireGuard socket")
		if err := s.plane.Reconnect(); err != nil {
			s.b.log().Warn("WireGuard socket reconnect failed", "err", err)
		}
	}
	age, ok := s.plane.HandshakeAge()
	h.HandshakeAge = age
	// configd drops the ad-hoc DHCP on network changes, taking our address and every route through it.
	lease, reason := s.lostReason(ctx, routes)
	if reason != "" {
		h.State, h.Reason = daemon.SessionLost, reason
		return h
	}
	if !ok || age > handshakeStaleAfter {
		h.State = daemon.SessionUnderlayDown
		return h
	}
	h.Lease = lease.Address.String()
	s.syncIPv6(ctx)
	h.IPv6 = s.v6.addr
	_ = s.routeSubnet6(ctx)
	h.Routes = s.installedRoutes()
	if s.v6.subnetGW == "" {
		h.PendingRoutes = s.v6.prefixes
	}
	pctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if rtt, err := s.plane.Ping(pctx); err == nil {
		h.Latency = &rtt
	}
	return h
}

// lostReason says what no longer matches the session as established, or "" when the session still matches.
func (s *session) lostReason(ctx context.Context, table []plan.SystemRoute) (plan.Lease, string) {
	lease, ok := s.currentLease(ctx)
	switch {
	case !ok:
		return lease, "no DHCP lease on " + hostIface
	case lease.Address != s.lease.Address:
		return lease, fmt.Sprintf("DHCP address changed from %s to %s", s.lease.Address, lease.Address)
	}
	if missing := s.missingRoutes(table); len(missing) > 0 {
		return lease, "routes missing from the table: " + strings.Join(missing, ", ")
	}
	if !s.v6Intact(ctx) {
		return lease, "IPv6 default routes no longer go through " + hostIface
	}
	return lease, ""
}

// installedRoutes is every route this session added, endpoint pins first.
func (s *session) installedRoutes() []plan.Route {
	rs := append(slices.Clone(s.pins), s.routes...)
	if s.v6.routes {
		if gw, err := netip.ParseAddr(s.v6.router); err == nil {
			for _, r := range plan.IPv6Default {
				rs = append(rs, plan.Route{Dest: netip.MustParsePrefix(r.Dest), Via: plan.NextHop{Gateway: gw}})
			}
		}
	}
	if gw, err := netip.ParseAddr(s.v6.subnetGW); err == nil {
		for _, p := range s.v6.prefixes {
			rs = append(rs, plan.Route{Dest: p, Via: plan.NextHop{Gateway: gw}})
		}
	}
	return rs
}

func (s *session) missingRoutes(table []plan.SystemRoute) []string {
	var missing []string
	for _, r := range append(slices.Clone(s.pins), s.routes...) {
		if !slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == r.Dest }) {
			missing = append(missing, r.Dest.String())
		}
	}
	return missing
}

func (s *session) v6Intact(ctx context.Context) bool {
	if !s.v6.routes {
		return true
	}
	for _, r := range plan.IPv6Default {
		out, _ := s.tool(ctx, cmdRoute, "-n", "get", "-inet6", r.Probe)
		if !strings.Contains(out, "interface: "+hostIface) {
			return false
		}
	}
	return true
}

func (s *session) routeTable(ctx context.Context) []plan.SystemRoute {
	out, _ := s.tool(ctx, cmdNetstat, "-rn", "-f", "inet")
	return plan.ParseRoutes(out)
}

func (s *session) repin(ctx context.Context, table []plan.SystemRoute) (changed bool) {
	gw := plan.PhysicalGateway(table)
	if !gw.IsValid() || !s.pinned.IsValid() {
		return false
	}
	moved := gw != s.pinned
	if moved {
		s.b.log().Info("physical gateway changed; re-pinning", "from", s.pinned, "to", gw)
	}
	for i, r := range s.pins {
		if !moved && slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == r.Dest }) {
			continue
		}
		if moved {
			_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-net", r.Dest.String(), s.pinned.String())
		} else {
			s.b.log().Info("Bridge endpoint route missing; re-pinning", "dest", r.Dest)
		}
		s.pins[i].Via.Gateway = gw
		_ = s.addRoute(ctx, s.pins[i])
		changed = true
	}
	s.pinned = gw
	return changed
}

// Close stops the data plane. The daemon replays the journal to undo the system changes.
func (s *session) Close() {
	if s.plane != nil {
		s.plane.Stop()
	}
}
