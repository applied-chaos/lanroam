//go:build linux

package linux

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// raWatcher learns the LAN router from RAs: Subnet mode's accept_ra_defrtr=0 leaves no kernel default to read, and
// the neighbour cache also flags zero-lifetime advertisers such as Thread border routers, which the RA's lifetime excludes.
type raWatcher struct {
	c       *ipv6.PacketConn
	ifindex int

	mu      sync.Mutex
	router  netip.Addr
	expires time.Time
}

// watchRouterAdverts must start before the interface comes up, to catch the answer to the kernel's solicitation.
func watchRouterAdverts(ifindex int) (*raWatcher, error) {
	c, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return nil, err
	}
	p := c.IPv6PacketConn()
	var f ipv6.ICMPFilter
	f.SetAll(true)
	f.Accept(ipv6.ICMPTypeRouterAdvertisement)
	if err := p.SetICMPFilter(&f); err != nil {
		_ = c.Close()
		return nil, err
	}
	if err := p.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagInterface, true); err != nil {
		_ = c.Close()
		return nil, err
	}
	w := &raWatcher{c: p, ifindex: ifindex}
	go w.read()
	return w, nil
}

func (w *raWatcher) read() {
	b := make([]byte, 1500)
	for {
		n, cm, src, err := w.c.ReadFrom(b)
		if err != nil {
			return
		}
		a, ok := src.(*net.IPAddr)
		if !ok || cm == nil || cm.IfIndex != w.ifindex {
			continue
		}
		from, _ := netip.AddrFromSlice(a.IP)
		if life, ok := plan.RouterAdvertLifetime(b[:n], cm.HopLimit); ok && from.IsLinkLocalUnicast() {
			w.saw(from, life, time.Now())
		}
	}
}

// saw keeps the current router while it is valid, so two routers on one LAN do not make the routes flap.
func (w *raWatcher) saw(from netip.Addr, life time.Duration, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case life == 0 && from == w.router:
		w.router = netip.Addr{}
	case life > 0 && (from == w.router || !w.router.IsValid() || now.After(w.expires)):
		w.router, w.expires = from, now.Add(life)
	}
}

// Router is the LAN's IPv6 router, or invalid while none has a current advertisement.
func (w *raWatcher) Router() netip.Addr { return w.routerAt(time.Now()) }

func (w *raWatcher) routerAt(now time.Time) netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.After(w.expires) {
		return netip.Addr{}
	}
	return w.router
}

func (w *raWatcher) Close() error { return w.c.Close() }
