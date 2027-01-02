//go:build linux

package linux

import (
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// raWatcher takes home IPv6 addresses and the LAN router from RAs: Subnet mode has no kernel default to read, and the
// neighbour cache also flags zero-lifetime advertisers such as Thread border routers.
type raWatcher struct {
	c    *ipv6.PacketConn
	nl   *netlink.Handle
	vx   netlink.Link
	done chan struct{}

	mu      sync.Mutex
	router  netip.Addr
	expires time.Time
}

// watchRouterAdverts must start before the interface comes up, to catch the answer to the kernel's solicitation.
func watchRouterAdverts(nl *netlink.Handle, vx netlink.Link) (*raWatcher, error) {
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
	w := &raWatcher{c: p, nl: nl, vx: vx, done: make(chan struct{})}
	go w.read()
	return w, nil
}

func (w *raWatcher) read() {
	defer close(w.done)
	b := make([]byte, 1500)
	for {
		n, cm, src, err := w.c.ReadFrom(b)
		if err != nil {
			return
		}
		a, ok := src.(*net.IPAddr)
		if !ok || cm == nil || cm.IfIndex != w.vx.Attrs().Index {
			continue
		}
		from, _ := netip.AddrFromSlice(a.IP)
		if life, ok := plan.RouterAdvertLifetime(b[:n], cm.HopLimit); ok && from.IsLinkLocalUnicast() {
			w.saw(from, life, time.Now())
			if err := w.takeAddresses(plan.HomePrefixes(b[:n])); err != nil {
				slog.Warn("cannot take a home IPv6 address", "err", err)
			}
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

// Close returns once the reader has stopped using the netlink handle.
func (w *raWatcher) Close() error {
	err := w.c.Close()
	<-w.done
	return err
}

// maxHomeAddresses is the kernel's own default limit on advertised addresses.
const maxHomeAddresses = 16

// takeAddresses gives lanroam-vx an address in each prefix. The kernel expires them, with their on-link routes.
func (w *raWatcher) takeAddresses(prefixes []plan.HomePrefix) error {
	if len(prefixes) == 0 {
		return nil
	}
	held, err := w.nl.AddrList(w.vx, netlink.FAMILY_V6)
	if err != nil {
		return err
	}
	held = slices.DeleteFunc(held, func(a netlink.Addr) bool {
		return a.Scope != int(netlink.SCOPE_UNIVERSE) || a.Flags&unix.IFA_F_TEMPORARY != 0
	})
	for _, p := range prefixes {
		ip := eui64(p.Prefix, w.vx.Attrs().HardwareAddr)
		var remaining uint32
		if i := slices.IndexFunc(held, func(a netlink.Addr) bool { return a.IP.Equal(ip) }); i >= 0 {
			remaining = uint32(held[i].ValidLft)
		} else if len(held) >= maxHomeAddresses {
			continue
		}
		valid := p.ValidFor(remaining)
		if valid == 0 {
			continue
		}
		a := netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(p.Prefix.Bits(), 128)},
			Flags: unix.IFA_F_MANAGETEMPADDR, ValidLft: lifetime(valid), PreferedLft: lifetime(p.Preferred)}
		if !p.OnLink {
			a.Flags |= unix.IFA_F_NOPREFIXROUTE
		}
		if err := w.nl.AddrReplace(w.vx, &a); err != nil {
			return fmt.Errorf("%s: %w", a.IPNet, err)
		}
		if remaining == 0 {
			held = append(held, a)
		}
	}
	return nil
}

// lifetime is seconds for netlink, whose int may have 32 bits. The cap is 68 years.
func lifetime(seconds uint32) int { return int(min(seconds, math.MaxInt32)) }

// eui64 is the address the kernel would choose in p for mac (RFC 4291 appendix A).
func eui64(p netip.Prefix, mac net.HardwareAddr) net.IP {
	ip := net.IP(p.Addr().AsSlice())
	copy(ip[8:], []byte{mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]})
	return ip
}
