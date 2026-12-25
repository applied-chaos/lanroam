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
)

const (
	cmdIfconfig = "/sbin/ifconfig"
	cmdIpconfig = "/usr/sbin/ipconfig"
	cmdRoute    = "/sbin/route"
	cmdNetstat  = "/usr/sbin/netstat"
	cmdNdp      = "/usr/sbin/ndp"
	cmdScutil   = "/usr/sbin/scutil"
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
	// filtering: a session's rules are loaded or about to be, so Release must leave them.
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
}

// target is how route names a destination: -net does not match a host route.
func target(dest netip.Prefix, host bool) []string {
	if host {
		return []string{"-host", dest.Addr().String()}
	}
	return []string{"-net", dest.String()}
}

func (h hop) args() []string {
	if h.gateway.IsValid() {
		return []string{h.gateway.String()}
	}
	return []string{"-interface", h.iface}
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

func (b *Backend) run(ctx context.Context, c command) (string, error) {
	out, err := b.Runner.Run(ctx, c.stdin, c.name, c.args...)
	// route exits 0 even when the kernel refuses the change.
	if err == nil && c.name == cmdRoute && strings.Contains(out, "route: writing to routing socket: ") {
		err = &CommandError{Cmd: strings.Join(append([]string{c.name}, c.args...), " "), Output: out, Err: errors.New("route change refused")}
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
	out, err := s.tool(ctx, cmdNetstat, "-rn", "-f", "inet")
	if err != nil {
		return err
	}
	table := ParseRoutes(out)
	gateway := PhysicalGateway(table)
	p, err := plan.Make(plan.Input{
		Mode: s.spec.Mode, Routes: s.spec.Routes, LANs: s.spec.LANs, Lease: s.lease, HostInterface: hostIface,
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
	s.endpointPins = p.Pins
	if err := s.removeShadowedRoutes(ctx, table, gateway); err != nil {
		return err
	}
	s.pinnedGateway = gateway
	s.dropVisitedRoutes(ctx, s.routeTable(ctx))
	for _, r := range p.Routes {
		if err := s.addRoute(ctx, r); err != nil {
			return err
		}
	}
	s.routes = p.Routes
	s.v6.prefixes = p.IPv6
	s.localDNS = s.spec.Mode == plan.Full && p.DNS == nil
	if err := s.applyFilter(ctx); err != nil {
		return err
	}
	if p.DNS != nil {
		if err := s.applyDNS(ctx, *p.DNS); err != nil {
			return err
		}
	}
	if err := s.establishIPv6(ctx); err != nil || !s.v6.routes {
		return err
	}
	return s.applyFilter(ctx) // IPv6 that was open until now goes through the tunnel
}

func (s *session) applyDNS(ctx context.Context, d plan.DNS) error {
	return s.apply(ctx, journal.Op{Kind: string(opDNS), Args: map[string]string{"key": dnsKey}}, command{name: cmdScutil, stdin: ScutilDNS(d, dnsKey)})
}

// followDNS takes up a DNS server the LAN first offers after connect.
func (s *session) followDNS(ctx context.Context, l plan.Lease) {
	if !s.localDNS || len(l.DNS) == 0 {
		return
	}
	if err := s.applyDNS(ctx, *plan.DNSFor(s.spec.Mode, l)); err != nil {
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
		return s.spec.Journal.Complete(id)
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
	h := hop{gateway: r.Via.Gateway}
	args := map[string]string{"dest": r.Dest.String()}
	if r.Via.Gateway.IsValid() {
		args["gateway"] = r.Via.Gateway.String()
	} else {
		args["interface"] = r.Via.Interface
		h.iface = r.Via.Interface
	}
	id, out, err := s.applyID(ctx, journal.Op{Kind: string(opRoute), Args: args}, command{name: cmdRoute, args: append([]string{"-n", "add", "-net", args["dest"]}, h.args()...)})
	if err != nil && strings.Contains(out, "File exists") {
		// The kernel already added the connected subnet route for the feth.
		if slices.ContainsFunc(s.routeTable(ctx), func(t plan.SystemRoute) bool {
			return t.Dest == r.Dest && (t.Gateway == r.Via.Gateway && t.Gateway.IsValid() || t.Interface == r.Via.Interface)
		}) {
			return nil
		}
		return routeConflict(r.Dest, err, s.spec.Journal.Complete(id))
	}
	return err
}

// routeConflict reports a route that is not ours. Callers complete its journal op first: undoing it would remove theirs.
func routeConflict(dest netip.Prefix, err, journalErr error) error {
	return errors.Join(fmt.Errorf("another network already uses %s: %w", dest, err), journalErr)
}

func (s *session) routeTable(ctx context.Context) []plan.SystemRoute {
	out, _ := s.tool(ctx, cmdNetstat, "-rn", "-f", "inet")
	return ParseRoutes(out)
}

func (s *session) repin(ctx context.Context, table []plan.SystemRoute) (changed bool) {
	gw := PhysicalGateway(table)
	if !gw.IsValid() || !s.pinnedGateway.IsValid() {
		return false
	}
	moved := gw != s.pinnedGateway
	if moved {
		s.b.log().Info("physical gateway changed; re-pinning", "from", s.pinnedGateway, "to", gw)
	}
	for i, r := range s.endpointPins {
		if !moved && slices.ContainsFunc(table, func(t plan.SystemRoute) bool { return t.Dest == r.Dest }) {
			continue
		}
		if moved {
			_, _ = s.tool(ctx, cmdRoute, "-n", "delete", "-net", r.Dest.String(), s.pinnedGateway.String())
		} else {
			s.b.log().Info("Bridge endpoint route missing; re-pinning", "dest", r.Dest)
		}
		s.endpointPins[i].Via.Gateway = gw
		_ = s.addRoute(ctx, s.endpointPins[i])
		changed = true
	}
	s.pinnedGateway = gw
	return changed
}
