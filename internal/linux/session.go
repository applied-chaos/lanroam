//go:build linux

package linux

import (
	"context"
	"github.com/applied-chaos/lanroam/internal/clock"
	"net/netip"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

const (
	staleHandshake = 3 * time.Minute
	renewRetry     = 15 * time.Second
	pingTimeout    = time.Second
)

type session struct {
	b      *Backend
	spec   daemon.Spec
	p      state.Connection
	nl     *netlink.Handle
	wg     *wgctrl.Client
	pinger bridge.Pinger

	dhcp      *dhcp.Client
	closeConn func() error
	physGW    netip.Addr
	endpoint  netip.Addr
	v6Router  netip.Addr // the LAN router the IPv6 defaults currently go through
	routes    []plan.Route

	ra         *raWatcher // nil unless Subnet mode has IPv6 prefixes
	v6Prefixes []netip.Prefix
	subnetGW   netip.Addr // the LAN router v6Prefixes go through; invalid while they wait

	mu      sync.Mutex
	lease   dhcp.Lease
	expires time.Time
	lost    bool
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
		if !sleep(ctx, lease.RenewAfter()) {
			return
		}
		for {
			nl, err := s.dhcp.Renew(ctx, lease)
			if err == nil && nl.Address == lease.Address {
				s.setLease(nl)
				break
			}
			if ctx.Err() != nil {
				return
			}
			if time.Now().After(expires) || (err == nil && nl.Address != lease.Address) {
				s.mu.Lock()
				s.lost = true
				s.mu.Unlock()
				return
			}
			if !sleep(ctx, renewRetry) {
				return
			}
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool { return clock.Sleep(ctx, d) == nil }

// handshakeAge is the time since the Bridge last answered, or -1 if it never has.
func (s *session) handshakeAge() time.Duration {
	dev, err := s.wg.Device(WGInterface)
	if err != nil || len(dev.Peers) == 0 || dev.Peers[0].LastHandshakeTime.IsZero() {
		return -1
	}
	return time.Since(dev.Peers[0].LastHandshakeTime)
}

func (s *session) Health(ctx context.Context) daemon.Health {
	s.repin()
	s.routeIPv6()
	s.routeSubnet6()
	s.mu.Lock()
	lost, lease := s.lost, s.lease
	s.mu.Unlock()
	h := daemon.Health{State: daemon.SessionConnected, Lease: lease.Address.String(), IPv6: s.globalIPv6(), Routes: s.installedRoutes()}
	h.PendingRoutes = s.pendingRoutes()
	if _, err := s.nl.LinkByName(VXLANInterface); err != nil {
		h.State, h.Reason = daemon.SessionLost, VXLANInterface+" is gone"
		return h
	}
	if lost {
		h.State, h.Reason = daemon.SessionLost, "DHCP lease could not be renewed"
		return h
	}
	if dev, err := s.wg.Device(WGInterface); err == nil && len(dev.Peers) > 0 {
		p := dev.Peers[0]
		h.RxBytes, h.TxBytes = uint64(p.ReceiveBytes), uint64(p.TransmitBytes)
		if !p.LastHandshakeTime.IsZero() {
			h.HandshakeAge = time.Since(p.LastHandshakeTime)
		}
		if p.LastHandshakeTime.IsZero() || h.HandshakeAge > staleHandshake {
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
	rs = append(rs, s.routes...)
	if s.v6Router.IsValid() {
		for _, d := range plan.IPv6Default {
			rs = append(rs, plan.Route{Dest: netip.MustParsePrefix(d.Dest), Via: plan.NextHop{Gateway: s.v6Router}})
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
