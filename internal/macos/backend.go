package macos

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

const (
	hostIface = "feth100"
	peerIface = "feth101"
	dnsKey    = "State:/Network/Service/lanroam/DNS"

	defaultMTU       = 1420
	defaultKeepalive = 25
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
	Logf     func(string, ...any)
}

// New returns the production backend.
func New() *Backend {
	return &Backend{
		Runner:   execRunner{},
		NewPlane: NewPlane,
		Sleep: func(ctx context.Context, d time.Duration) error {
			select {
			case <-time.After(d):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		Logf: log.Printf,
	}
}

// Journal op kinds, each with the Args that undo it.
const (
	opFeth   = "feth"   // name
	opRoute  = "route"  // dest, and gateway or interface
	opRoute6 = "route6" // dest, gateway
	opDNS    = "dns"    // key
	opDHCP   = "dhcp"   // interface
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

func hopArgs(args map[string]string) []string {
	if gw := args["gateway"]; gw != "" {
		return []string{gw}
	}
	return []string{"-interface", args["interface"]}
}

func undoCommand(op journal.Op) (command, bool) {
	a := op.Args
	switch op.Kind {
	case opFeth:
		return command{name: cmdIfconfig, args: []string{a["name"], "destroy"}}, true
	case opRoute:
		return command{name: cmdRoute, args: append([]string{"-n", "delete", "-net", a["dest"]}, hopArgs(a)...)}, true
	case opRoute6:
		return command{name: cmdRoute, args: []string{"-n", "delete", "-inet6", a["dest"], a["gateway"]}}, true
	case opDNS:
		return command{name: cmdScutil, stdin: "remove " + a["key"] + "\n"}, true
	case opDHCP:
		return command{name: cmdIpconfig, args: []string{"set", a["interface"], "NONE"}}, true
	}
	return command{}, false
}

// alreadyGone matches what the tools print when the thing an undo removes no longer exists.
func alreadyGone(out string) bool {
	for _, s := range []string{"not in table", "does not exist", "No such", "not found"} {
		if strings.Contains(out, s) {
			return true
		}
	}
	return false
}

// Undo reverses one journalled change. Changes that are already gone are not errors, so replay can be retried.
func (b *Backend) Undo(ctx context.Context, op journal.Op) error {
	c, ok := undoCommand(op)
	if !ok {
		return fmt.Errorf("unknown journal op %q", op.Kind)
	}
	out, err := b.Runner.Run(ctx, c.stdin, c.name, c.args...)
	if err != nil && !alreadyGone(out) {
		return err
	}
	return nil
}

// Connect brings a Network up: feth pair, data plane, DHCP, routes, DNS and IPv6.
func (b *Backend) Connect(ctx context.Context, spec daemon.Spec) (daemon.Session, error) {
	s, err := newSession(b, spec)
	if err != nil {
		return nil, err
	}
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
		addr   string
		routes bool
	}
}

func newSession(b *Backend, spec daemon.Spec) (*session, error) {
	p := spec.Device.Profile
	ep, err := netip.ParseAddrPort(p.Endpoint)
	if err != nil || !ep.Addr().Is4() {
		return nil, fmt.Errorf("profile endpoint %q is not an IPv4 host:port", p.Endpoint)
	}
	local, err1 := netip.ParseAddr(p.DeviceAddress)
	remote, err2 := netip.ParseAddr(p.BridgeAddress)
	if err1 != nil || err2 != nil || !local.Is4() || !remote.Is4() {
		return nil, fmt.Errorf("profile addresses %q and %q are not IPv4", p.DeviceAddress, p.BridgeAddress)
	}
	mtu, keepalive := p.MTU, uint16(p.Keepalive)
	if mtu == 0 {
		mtu = defaultMTU
	}
	if keepalive == 0 {
		keepalive = defaultKeepalive
	}
	return &session{b: b, spec: spec, mtu: mtu - vxlan.Overhead, cfg: PlaneConfig{
		FrameInterface: peerIface, Endpoint: ep, Local: local, Remote: remote,
		PrivateKey: spec.Device.PrivateKey, PeerPublicKey: p.BridgePublicKey, Keepalive: keepalive,
	}}, nil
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
	op.Network = s.spec.Network
	if _, err := s.spec.Journal.Record(op); err != nil {
		return "", err
	}
	return s.run(ctx, do)
}

func (s *session) establish(ctx context.Context) error {
	for _, name := range []string{hostIface, peerIface} {
		_, _ = s.tool(ctx, cmdIfconfig, name, "destroy")
		if err := s.apply(ctx, journal.Op{Kind: opFeth, Args: map[string]string{"name": name}}, command{name: cmdIfconfig, args: []string{name, "create"}}); err != nil {
			return err
		}
	}
	mtu := fmt.Sprint(s.mtu)
	for _, args := range [][]string{
		{hostIface, "peer", peerIface},
		{hostIface, "lladdr", s.mac(), "mtu", mtu, "up"},
		{peerIface, "mtu", mtu, "up"},
	} {
		if _, err := s.tool(ctx, cmdIfconfig, args...); err != nil {
			return err
		}
	}
	s.b.Logf("feth mtu %s, endpoint %s", mtu, s.cfg.Endpoint)

	pl, err := s.b.NewPlane(s.cfg)
	if err != nil {
		return err
	}
	s.plane = pl
	if err := pl.Start(); err != nil {
		return err
	}
	if err := s.waitFor(ctx, 10, func() bool { _, ok := pl.HandshakeAge(); return ok }); err != nil {
		return fmt.Errorf("no WireGuard handshake with the Bridge within 10s: %w", err)
	}

	if err := s.apply(ctx, journal.Op{Kind: opDHCP, Args: map[string]string{"interface": hostIface}}, command{name: cmdIpconfig, args: []string{"set", hostIface, "DHCP"}}); err != nil {
		return err
	}
	if err := s.waitFor(ctx, 30, func() bool { l, ok := s.currentLease(ctx); s.lease = l; return ok }); err != nil {
		return fmt.Errorf("no DHCP lease from the LAN within 30s: %w", err)
	}
	s.b.Logf("lease %s router %s", s.lease.Address, s.lease.Router)

	out, err := s.tool(ctx, cmdNetstat, "-rn", "-f", "inet")
	if err != nil {
		return err
	}
	gateway := plan.PhysicalGateway(plan.ParseRoutes(out))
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
	for _, r := range p.Routes {
		if err := s.addRoute(ctx, r); err != nil {
			return err
		}
	}
	s.routes = p.Routes
	if p.DNS != nil {
		if err := s.apply(ctx, journal.Op{Kind: opDNS, Args: map[string]string{"key": dnsKey}}, command{name: cmdScutil, stdin: p.DNS.Scutil(dnsKey)}); err != nil {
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

// mac is stable per Device so the LAN's DHCP server hands back the same lease. Locally administered, unicast.
func (s *session) mac() string {
	h := sha256.Sum256([]byte("lanroam:" + s.spec.Device.DeviceID))
	h[0] = h[0]&^0x01 | 0x02
	return net.HardwareAddr(h[:6]).String()
}

func (s *session) currentLease(ctx context.Context) (plan.Lease, bool) {
	out, err := s.tool(ctx, cmdIpconfig, "getpacket", hostIface)
	if err != nil {
		return plan.Lease{}, false
	}
	return plan.ParseLease(out)
}

func (s *session) addRoute(ctx context.Context, r plan.Route) error {
	args := map[string]string{"dest": r.Dest.String()}
	expect := "interface: " + r.Via.Interface
	if r.Via.Gateway.IsValid() {
		args["gateway"] = r.Via.Gateway.String()
		expect = "gateway: " + args["gateway"]
	} else {
		args["interface"] = r.Via.Interface
	}
	out, err := s.applyOut(ctx, journal.Op{Kind: opRoute, Args: args}, command{name: cmdRoute, args: append([]string{"-n", "add", "-net", args["dest"]}, hopArgs(args)...)})
	if err != nil && strings.Contains(out, "File exists") {
		// The kernel already added the connected subnet route for the feth.
		got, gerr := s.tool(ctx, cmdRoute, "-n", "get", r.Dest.Addr().String())
		if gerr == nil && strings.Contains(got, expect) {
			return nil
		}
	}
	return err
}

func (s *session) establishIPv6(ctx context.Context) error {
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
		s.b.Logf("no public IPv6 on the LAN yet; IPv6 internet stays on the local network")
		out, _ := s.tool(ctx, cmdIfconfig, hostIface)
		s.v6.addr = plan.ULAIPv6(out)
	}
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
	// Thread border routers also send RAs; only the router that owns our prefix is a real gateway.
	rs, _ := s.tool(ctx, cmdNdp, "-rn")
	ps, _ := s.tool(ctx, cmdNdp, "-pn")
	defaults := plan.NDPRouters(rs, hostIface)
	var router string
	for _, a := range plan.NDPAdvertisers(ps, addr, hostIface) {
		if strings.Contains(strings.Join(defaults, " "), a) {
			router = a
			break
		}
	}
	if router == "" {
		s.b.Logf("ipv6 %s has no default router; home IPv6 is LAN-only", addr)
		return true, nil
	}
	if s.spec.Mode == plan.Full && !s.v6.routes {
		for _, r := range plan.IPv6Default {
			op := journal.Op{Kind: opRoute6, Args: map[string]string{"dest": r.Dest, "gateway": router}}
			if err := s.apply(ctx, op, command{name: cmdRoute, args: []string{"-n", "add", "-inet6", r.Dest, router}}); err != nil {
				return false, err
			}
		}
		s.v6.routes = true
	}
	return true, nil
}

// Health checks the session and repairs what it can: it re-pins the endpoint after a gateway change and rebinds the socket after an address change.
func (s *session) Health(ctx context.Context) daemon.Health {
	h := daemon.Health{State: daemon.SessionConnected, IPv6: s.v6.addr}
	h.RxBytes, h.TxBytes = s.plane.Stats()
	out, _ := s.tool(ctx, cmdNetstat, "-rn", "-f", "inet")
	routes := plan.ParseRoutes(out)
	s.repin(ctx, routes)
	if s.plane.SourceAddressStale() {
		s.b.Logf("local address changed, reconnecting WireGuard socket")
		if err := s.plane.Reconnect(); err != nil {
			s.b.Logf("reconnect: %v", err)
		}
	}
	age, ok := s.plane.HandshakeAge()
	h.HandshakeAge = age
	if !ok || age > handshakeStaleAfter {
		h.State = daemon.SessionUnderlayDown
		return h
	}
	// configd drops the ad-hoc DHCP on network changes, taking our address and every route through it.
	lease, ok := s.currentLease(ctx)
	if !ok || lease.Address != s.lease.Address || !s.routesPresent(routes) || !s.v6Intact(ctx) {
		h.State = daemon.SessionLost
		return h
	}
	h.Lease = lease.Address.String()
	if plan.GlobalIPv6("inet6 "+s.v6.addr) == "" {
		_, _ = s.routeIPv6(ctx)
		h.IPv6 = s.v6.addr
	}
	return h
}

func (s *session) routesPresent(table []plan.SystemRoute) bool {
	for _, r := range append(slices.Clone(s.pins), s.routes...) {
		if !slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == r.Dest }) {
			return false
		}
	}
	return true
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

func (s *session) repin(ctx context.Context, table []plan.SystemRoute) {
	gw := plan.PhysicalGateway(table)
	if !gw.IsValid() || !s.pinned.IsValid() || gw == s.pinned {
		return
	}
	s.b.Logf("physical gateway %s -> %s, re-pinning", s.pinned, gw)
	for i, r := range s.pins {
		_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-net", r.Dest.String(), s.pinned.String())
		s.pins[i].Via.Gateway = gw
		_ = s.addRoute(ctx, s.pins[i])
	}
	s.pinned = gw
}

// Close stops the data plane. The daemon replays the journal to undo the system changes.
func (s *session) Close() {
	if s.plane != nil {
		s.plane.Stop()
	}
}
