//go:build linux

package linux

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

const (
	renewRetry  = 15 * time.Second
	pingTimeout = time.Second
)

type session struct {
	b      *Backend
	spec   daemon.Spec
	p      state.Connection
	nl     *netlink.Handle
	wg     *wgctrl.Client
	pinger bridge.Pinger
	// localDNS: Full mode and the LAN has given no DNS server.
	localDNS bool
	dns      sessionDNS

	dhcp      *dhcp.Client
	closeConn func() error
	physGW    netip.Addr
	endpoint  netip.Addr
	v6        plan.FullIPv6
	routes    []plan.Route
	contest   plan.Contest
	shadowed  map[routeOp]uint64        // journal entry of each route shadowRoute removed
	ownRoutes map[netip.Prefix][]uint64 // journal entries of the routes from replaceRoute
	pins      map[hop]bool              // every way the Bridge was pinned to
	claimed   []plan.Route              // home addresses taken from the local network
	filter    struct {
		recorded bool
		rules    [][]expr.Any
		loaded   [][]expr.Any // the same rules as the kernel lists them
	}
	filter6 [][]expr.Any // as the kernel lists them
	visited struct {
		contest plan.Contest
		warned  bool
	}

	ra         *raWatcher // nil when the host has no IPv6
	v6Prefixes []netip.Prefix
	subnetGW   netip.Addr // the LAN router v6Prefixes go through; invalid while they wait

	mu      sync.Mutex
	lease   dhcp.Lease
	expires time.Time
	lost    string // why the lease ended, or "" while it is held
	cancel  context.CancelFunc
	done    chan struct{}
}

func (s *session) setLease(l dhcp.Lease) {
	s.mu.Lock()
	s.lease, s.expires = l, time.Now().Add(l.Duration)
	s.mu.Unlock()
}

func (s *session) startRenewing() {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.done = cancel, make(chan struct{})
	go func() {
		defer close(s.done)
		s.renewLoop(ctx)
	}()
}

// renewLoop extends the lease at T1 and marks the session lost if it cannot before expiry.
func (s *session) renewLoop(ctx context.Context) {
	for {
		s.mu.Lock()
		lease, expires := s.lease, s.expires
		s.mu.Unlock()
		if clock.Sleep(ctx, lease.RenewAfter()) != nil {
			return
		}
		for {
			nl, err := s.renew(ctx, lease)
			if err == nil && nl.Address == lease.Address {
				s.setLease(nl)
				break
			}
			if ctx.Err() != nil {
				return
			}
			// Outside the reported subnets may mean a renumbered home LAN, which only a rebuild can tell.
			var outside *plan.OutsideLANsError
			if time.Now().After(expires) || (err == nil && nl.Address != lease.Address) || errors.As(err, &outside) {
				s.mu.Lock()
				s.lost = "DHCP lease could not be renewed"
				if err != nil {
					s.lost += ": " + err.Error()
				}
				s.mu.Unlock()
				return
			}
			if clock.Sleep(ctx, renewRetry) != nil {
				return
			}
		}
	}
}

func (s *session) renew(ctx context.Context, held dhcp.Lease) (dhcp.Lease, error) {
	l, err := s.dhcp.Renew(ctx, held)
	if err != nil {
		return dhcp.Lease{}, err
	}
	return l, plan.CheckLease(l.Subnet, s.spec.LANs)
}

// handshakeAge is the time since the Bridge last answered, or -1 if it never has.
func (s *session) handshakeAge() time.Duration {
	dev, err := s.wg.Device(WGInterface)
	if err != nil || len(dev.Peers) == 0 || dev.Peers[0].LastHandshakeTime.IsZero() {
		return -1
	}
	return time.Since(dev.Peers[0].LastHandshakeTime)
}

func (s *session) Health(ctx context.Context) daemon.Health {
	pathKnown := s.repin()
	errIPv6 := s.routeIPv6()
	s.routeSubnet6()
	s.mu.Lock()
	lost, lease := s.lost, s.lease
	s.mu.Unlock()
	s.followDNS(ctx, lease)
	if err := s.keepDNS(ctx); err != nil {
		slog.Warn("cannot keep the home DNS settings", "err", err)
	}
	h := daemon.Health{State: daemon.SessionConnected, LocalDNS: s.localDNS, DNSContested: s.dns.contested, Lease: lease.Address.String(), IPv6: s.globalIPv6(), Routes: s.installedRoutes()}
	h.PendingRoutes = s.pendingRoutes()
	h.RefusedDomain = plan.RefusedDomain(s.spec.Mode, toPlanLease(lease))
	if _, err := s.nl.LinkByName(VXLANInterface); err != nil {
		h.State, h.Reason = daemon.SessionLost, VXLANInterface+" is gone"
		return h
	}
	if lost != "" {
		h.State, h.Reason = daemon.SessionLost, lost
		return h
	}
	if errIPv6 != nil {
		h.State, h.Reason = daemon.SessionLost, errIPv6.Error()
		return h
	}
	if err := s.shadow(lease.Subnet, pathKnown); err != nil {
		h.State, h.Reason = daemon.SessionLost, err.Error()
		return h
	}
	if err := s.claimHome(lease); err != nil {
		h.State, h.Reason = daemon.SessionLost, err.Error()
		return h
	}
	if err := s.stayInTunnel(lease.Subnet); err != nil {
		h.State, h.Reason = daemon.SessionLost, err.Error()
		return h
	}
	if dev, err := s.wg.Device(WGInterface); err == nil && len(dev.Peers) > 0 {
		p := dev.Peers[0]
		h.RxBytes, h.TxBytes = uint64(p.ReceiveBytes), uint64(p.TransmitBytes)
		if !p.LastHandshakeTime.IsZero() {
			h.HandshakeAge = time.Since(p.LastHandshakeTime)
		}
		if p.LastHandshakeTime.IsZero() || h.HandshakeAge > daemon.HandshakeStaleAfter {
			h.State = daemon.SessionUnderlayDown
		}
	}
	if h.State == daemon.SessionConnected && s.pinger != nil {
		if rtt, err := s.pinger.Ping(ctx, s.p.Device, s.p.Bridge, pingTimeout); err == nil {
			h.Latency = &rtt
		}
	}
	return h
}

// installedRoutes is every route this session added: the endpoint pin, the lease routes and any IPv6 routes.
func (s *session) installedRoutes() []plan.Route {
	var rs []plan.Route
	if s.endpoint.IsValid() {
		rs = append(rs, plan.Route{Dest: netip.PrefixFrom(s.endpoint, s.endpoint.BitLen()), Via: plan.NextHop{Gateway: s.physGW}})
	}
	rs = append(append(rs, s.routes...), s.claimed...)
	if router := s.v6.Router(); router.IsValid() {
		for _, d := range plan.IPv6Default {
			rs = append(rs, plan.Route{Dest: netip.MustParsePrefix(d.Dest), Via: plan.NextHop{Gateway: router}})
		}
	}
	if s.subnetGW.IsValid() {
		for _, p := range s.v6Prefixes {
			rs = append(rs, plan.Route{Dest: p, Via: plan.NextHop{Gateway: s.subnetGW}})
		}
	}
	return rs
}

// Close stops the renewal loop and releases handles. The daemon undoes the system changes from the journal.
func (s *session) Close() {
	if s.cancel != nil {
		s.cancel()
		<-s.done
	}
	if s.closeConn != nil {
		_ = s.closeConn()
	}
	if s.ra != nil {
		_ = s.ra.Close()
	}
	s.nl.Close()
	_ = s.wg.Close()
}
