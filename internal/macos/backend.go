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
	"sync/atomic"
	"time"

	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const (
	hostIface = "feth100"
	peerIface = "feth101"
	dnsKey    = "State:/Network/Service/lanroam/DNS"
	ipv4Key   = "State:/Network/Service/lanroam/IPv4"
	ipv6Key   = "State:/Network/Service/lanroam/IPv6"
)

const (
	cmdIfconfig = "/sbin/ifconfig"
	cmdIpconfig = "/usr/sbin/ipconfig"
	cmdRoute    = "/sbin/route"
	cmdNetstat  = "/usr/sbin/netstat"
	cmdNdp      = "/usr/sbin/ndp"
	cmdScutil   = "/usr/sbin/scutil"
	cmdArp      = "/usr/sbin/arp"
	cmdPing     = "/sbin/ping"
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

	pf pfRef // the hold's
	// filtering: a session's rules are in force, so Release must leave them.
	filtering atomic.Bool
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

type command struct {
	stdin string
	name  string
	args  []string
}

// hop is where a route goes: a gateway, or failing that an interface.
type hop struct {
	gateway netip.Addr
	iface   string
	scope   string // only sockets bound to this interface use the route
}

// target is how route names a destination: -net does not match a host route.
func target(dest netip.Prefix, host bool) []string {
	if host {
		return []string{"-host", dest.Addr().String()}
	}
	return []string{"-net", dest.String()}
}

func (h hop) args() []string {
	args := []string{"-interface", h.iface}
	if h.gateway.IsValid() {
		args = []string{h.gateway.String()}
	}
	if h.scope != "" {
		args = append(args, "-ifscope", h.scope)
	}
	return args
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

var (
	errRouteRefused      = errors.New("route change refused")
	errNoPhysicalGateway = errors.New("no physical default gateway to pin the WireGuard endpoint to")
)

func (b *Backend) run(ctx context.Context, c command) (string, error) {
	out, err := b.Runner.Run(ctx, c.stdin, c.name, c.args...)
	// route exits 0 even when the kernel refuses the change.
	if err == nil && c.name == cmdRoute && strings.Contains(out, "route: writing to routing socket: ") {
		err = &CommandError{Cmd: strings.Join(append([]string{c.name}, c.args...), " "), Output: out, Err: errRouteRefused}
	}
	return out, err
}

func (s *session) tool(ctx context.Context, name string, args ...string) (string, error) {
	return s.b.run(ctx, command{name: name, args: args})
}

// apply journals the change before making it, so a crash in between still gets undone.
func (s *session) apply(ctx context.Context, op journal.Op, do command) error {
	_, _, err := s.applyID(ctx, op, do)
	return err
}

func (s *session) applyID(ctx context.Context, op journal.Op, do command) (uint64, string, error) {
	op.Network = s.spec.Network
	id, err := s.spec.Journal.Record(op)
	if err != nil {
		return 0, "", err
	}
	out, err := s.b.run(ctx, do)
	if errors.Is(err, errRouteRefused) {
		// Nothing changed, and undo could hit someone else's route to the same place.
		err = errors.Join(err, s.spec.Journal.Complete(id))
	}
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
		// Before peer: macOS DHCP keeps the hardware address the interface has when the pair is joined.
		{hostIface, "lladdr", s.cfg.MAC.String(), "mtu", mtu, "up"},
		{hostIface, "peer", peerIface},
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
	table, err := readRoutes(ctx, s.b.Runner, "inet")
	if err != nil {
		return err
	}
	gateway := PhysicalGateway(table)
	s.shared, _ = s.findShared(ctx, table)
	p, err := plan.Make(plan.Input{
		Mode: s.spec.Mode, Routes: s.spec.Routes, LANs: s.spec.LANs, Lease: s.lease, HostInterface: hostIface,
	})
	if err != nil {
		return err
	}
	if !gateway.IsValid() && slices.ContainsFunc(s.pinnedEndpoints(table), p.Covers) {
		return errNoPhysicalGateway
	}
	if err := s.planShared(ctx, &p); err != nil {
		return err
	}
	s.routes, s.v6.prefixes = p.Routes, p.IPv6
	s.dropHomeRoutes(ctx, table)
	if err := s.pinEndpoint(ctx, table, gateway); err != nil {
		return err
	}
	if err := s.removeShadowedRoutes(ctx, table, gateway); err != nil {
		return err
	}
	if err := s.holdLocalRouter(ctx); err != nil {
		return err
	}
	s.takeRouterAddress(ctx, table)
	if s.dropVisitedRoutes(ctx, s.routeTable(ctx)) {
		s.repin(ctx, s.routeTable(ctx))
	}
	for _, r := range p.Routes {
		if err := s.addRoute(ctx, r); err != nil {
			return err
		}
	}
	s.localDNS = s.spec.Mode == plan.Full && p.DNS == nil
	if err := s.applyFilter(ctx); err != nil {
		return err
	}
	if p.DNS != nil {
		if err := s.applyDNS(ctx, *p.DNS); err != nil {
			return err
		}
	}
	if err := s.establishIPv6(ctx); err != nil {
		return err
	}
	s.dropHomeRoutes(ctx, s.routeTable(ctx))
	if s.v6.full.Router().IsValid() { // IPv6 that was open until now goes through the tunnel
		if err := s.applyFilter(ctx); err != nil {
			return err
		}
	}
	table = s.routeTable(ctx)
	s.syncPrimary(ctx, table)
	s.lastHealthy = snapshotOf(table, s.interfaces(ctx))
	return nil
}

func (s *session) applyDNS(ctx context.Context, d plan.DNS) error {
	script := ScutilDNS(d, dnsKey)
	err := s.apply(ctx, journal.Op{Kind: string(opDNS), Args: map[string]string{"key": dnsKey}}, command{name: cmdScutil, stdin: script})
	if err == nil {
		s.appliedDNSScript = script
	}
	return err
}

// followDNS takes up a DNS server or home domain the LAN first offers after connect.
func (s *session) followDNS(ctx context.Context, l plan.Lease) {
	d := plan.DNSFor(s.spec.Mode, l)
	if s.appliedDNSScript != "" || d == nil {
		return
	}
	if err := s.applyDNS(ctx, *d); err != nil {
		s.b.log().Warn("cannot send names to LAN DNS", "err", err)
		return
	}
	s.localDNS = false
	if err := s.applyFilter(ctx); err != nil {
		s.b.log().Warn("cannot block local DNS", "err", err) // the next check reports the session lost
	}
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
	return ParseLease(out)
}

func (s *session) removeShadowedRoutes(ctx context.Context, table []plan.SystemRoute, gateway netip.Addr) error {
	keep := []netip.Addr{s.cfg.Endpoint.Addr()}
	if gateway.IsValid() {
		keep = append(keep, gateway)
	}
	for _, sh := range plan.Shadow(s.lease.Subnet, hostIface, keep, table) {
		if sh.Interface == "lo0" {
			continue
		}
		if !s.visited.contest.Removable(sh, time.Now()) {
			return fmt.Errorf("another program keeps adding the route %s on %s", sh.Dest, sh.Interface)
		}
		if err := s.shadowRoute(ctx, sh); err != nil {
			return fmt.Errorf("shadow %s: %w", sh.Dest, err)
		}
	}
	return nil
}

// shadowRoute removes a route until disconnecting, keeping one journal entry for it however often it comes back.
func (s *session) shadowRoute(ctx context.Context, sh plan.SystemRoute) error {
	h := hop{gateway: sh.Gateway}
	args := map[string]string{"dest": sh.Dest.String()}
	if sh.Gateway.IsValid() {
		args["gateway"] = sh.Gateway.String()
	} else {
		args["interface"] = sh.Interface
		h.iface = sh.Interface
	}
	if sh.Host {
		args["type"] = "host"
	}
	if s.b.leaseOffers(ctx, sh.Interface, sh.Dest) {
		args["dhcp"] = sh.Interface
	}
	id, out, err := s.applyID(ctx, journal.Op{Kind: string(opShadow), Args: args}, command{name: cmdRoute, args: slices.Concat([]string{"-n", "delete"}, target(sh.Dest, sh.Host), h.args())})
	if strings.Contains(out, "not in table") && !slices.Contains(s.routeTable(ctx), sh) {
		return nil
	}
	if err != nil {
		return err
	}
	old, again := s.visited.removed[sh]
	if s.visited.removed == nil {
		s.visited.removed = map[plan.SystemRoute]uint64{}
	}
	s.visited.removed[sh] = id
	if again {
		return s.spec.Journal.Complete(old)
	}
	return nil
}

func (b *Backend) leaseOffers(ctx context.Context, iface string, dest netip.Prefix) bool {
	out, err := b.Runner.Run(ctx, "", cmdIpconfig, "getpacket", iface)
	return err == nil && offersRoute(out, dest)
}

func (s *session) addRoute(ctx context.Context, r plan.Route) error {
	_, err := s.addRouteID(ctx, r)
	return err
}

func (s *session) hopOf(r plan.Route) hop {
	switch {
	case !r.Via.Gateway.IsValid():
		return hop{iface: r.Via.Interface}
	case s.routerMAC != "" && r.Via.Gateway == s.lease.Router:
		return hop{gateway: routerStandIn}
	}
	return hop{gateway: r.Via.Gateway}
}

func (s *session) addRouteID(ctx context.Context, r plan.Route) (uint64, error) {
	h := s.hopOf(r)
	args := map[string]string{"dest": r.Dest.String()}
	if h.gateway.IsValid() {
		args["gateway"] = h.gateway.String()
	} else {
		args["interface"] = h.iface
	}
	id, out, err := s.applyID(ctx, journal.Op{Kind: string(opRoute), Args: args}, command{name: cmdRoute, args: append([]string{"-n", "add", "-net", args["dest"]}, h.args()...)})
	if err != nil && strings.Contains(out, "File exists") {
		// The kernel already added the connected subnet route for the feth.
		if slices.ContainsFunc(s.routeTable(ctx), func(t plan.SystemRoute) bool {
			return t.Dest == r.Dest && (t.Gateway == h.gateway && t.Gateway.IsValid() || t.Interface == h.iface)
		}) {
			return id, nil
		}
		return id, routeConflict(r.Dest, err)
	}
	return id, err
}

func (s *session) addScopedRoute(ctx context.Context, r plan.Route, scope string) error {
	h := hop{gateway: r.Via.Gateway, iface: r.Via.Interface, scope: scope}
	args := map[string]string{"dest": r.Dest.String(), "scope": scope}
	if h.gateway.IsValid() {
		args["gateway"] = h.gateway.String()
	} else {
		args["interface"] = h.iface
	}
	_, out, err := s.applyID(ctx, journal.Op{Kind: string(opRoute), Args: args}, command{name: cmdRoute, args: slices.Concat([]string{"-n", "add", "-net", args["dest"]}, h.args())})
	if strings.Contains(out, "File exists") {
		return nil
	}
	return err
}

func routeConflict(dest netip.Prefix, err error) error {
	return fmt.Errorf("another network already uses %s: %w", dest, err)
}

func (s *session) routeTable(ctx context.Context) []plan.SystemRoute {
	table, _ := readRoutes(ctx, s.b.Runner, "inet")
	return table
}

// pinnedEndpoints is the Bridge's address if it needs its own route: closer than any of ours, and by the physical network.
func (s *session) pinnedEndpoints(table []plan.SystemRoute) []netip.Addr {
	ep := s.cfg.Endpoint.Addr()
	// A socket bound to the local interface needs no route of its own.
	if !ep.Is4() || ep.IsLoopback() || s.shared.iface != "" || s.onLink(table, ep) {
		return nil
	}
	return []netip.Addr{ep}
}

// onLink reports whether the local network reaches a directly, by a closer route than ours. Such an address needs no pin,
// and cannot have one when it is the router: macOS refuses a route to an address by way of itself.
func (s *session) onLink(table []plan.SystemRoute, a netip.Addr) bool {
	ours := 1 // Full mode's halves of the internet
	for _, p := range append([]netip.Prefix{s.lease.Subnet}, s.spec.Routes...) {
		if p.Contains(a) {
			ours = max(ours, p.Bits())
		}
	}
	return slices.ContainsFunc(table, func(r plan.SystemRoute) bool {
		return !strings.HasPrefix(r.Interface, "feth") && !r.Gateway.IsValid() && r.Dest.Contains(a) && r.Dest.Bits() > ours
	})
}

// pinEndpoint gives the Bridge its own route by the physical gateway. Without a gateway there is nothing to pin it to.
func (s *session) pinEndpoint(ctx context.Context, table []plan.SystemRoute, gateway netip.Addr) error {
	eps := s.pinnedEndpoints(table)
	if len(eps) == 0 || !gateway.IsValid() {
		return nil
	}
	pin := plan.Route{Dest: netip.PrefixFrom(eps[0], 32), Via: plan.NextHop{Gateway: gateway}}
	id, err := s.addRouteID(ctx, pin)
	s.pin = &endpointPin{pin, id}
	if errors.Is(err, errRouteRefused) && eps[0] == gateway && s.lease.Subnet.Contains(gateway) {
		return routeConflict(s.lease.Subnet, err)
	}
	return err
}

func (s *session) unpinEndpoint(ctx context.Context, table []plan.SystemRoute) {
	pin := s.pin
	// The new network may have its own route to this address, which delete would take instead of a pin that has gone.
	if slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == pin.Dest && t.Gateway == pin.Via.Gateway }) {
		_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-net", pin.Dest.String(), pin.Via.Gateway.String())
	}
	_ = s.spec.Journal.Complete(pin.id)
	s.pin = nil
}

// repin keeps the Bridge's route right as the Mac moves between networks.
func (s *session) repin(ctx context.Context, table []plan.SystemRoute) (changed bool) {
	gw := PhysicalGateway(table)
	wanted := len(s.pinnedEndpoints(table)) > 0
	if wanted && !gw.IsValid() {
		return false
	}
	if pin := s.pin; pin != nil {
		present := slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == pin.Dest })
		if wanted && present && pin.Via.Gateway == gw {
			return false
		}
		s.b.log().Info("re-pinning the Bridge endpoint", "dest", pin.Dest, "from", pin.Via.Gateway, "to", gw, "direct", !wanted)
		s.unpinEndpoint(ctx, table)
		changed = true
	}
	if wanted {
		if err := s.pinEndpoint(ctx, table, gw); err != nil {
			s.b.log().Warn("cannot pin the Bridge endpoint", "err", err)
		}
		changed = true
	}
	return changed
}
