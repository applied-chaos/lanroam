//go:build linux

package linux

import (
	"bytes"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

var (
	outside      = netip.MustParseAddr("2001:db8:ffff::1")
	outsideHigh  = netip.MustParseAddr("3fff::1")
	bridgeAddr   = netip.MustParseAddr("2001:db8:b::1")
	homeLANHost  = netip.MustParseAddr("fd00:160::20")
	neighbourLL  = netip.MustParseAddr("fe80::dead")
	hostGlobal   = "2001:db8:1::2/64"
	advertisedUp = []netip.Prefix{netip.MustParsePrefix("2000::/4"), netip.MustParsePrefix("3000::/4")}
)

type fullIPv6Host struct {
	h              *netlink.Handle
	s              *session
	journal        string
	phys, attacker netlink.Link
	vx, homeLAN    netlink.Link
	homeRouter     netip.Addr
}

func newFullIPv6Host(t *testing.T, local plan.LocalIPv6) *fullIPv6Host {
	t.Helper()
	f := &fullIPv6Host{h: netnsHandle(t), journal: filepath.Join(t.TempDir(), "journal")}
	lo, err := f.h.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.h.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	f.phys, f.attacker = f.veth(t, "phys0", "atk0")
	f.vx, f.homeLAN = f.veth(t, VXLANInterface, "lan0")
	f.homeRouter = linkLocal(t, f.h, f.homeLAN)
	linkLocal(t, f.h, f.attacker)
	linkLocal(t, f.h, f.phys)
	addr, err := netlink.ParseAddr(hostGlobal)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.h.AddrAdd(f.phys, addr); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{outside, outsideHigh, bridgeAddr, neighbourLL, homeLANHost} {
		f.neighbour(t, f.phys, a, f.attacker)
	}
	f.neighbour(t, f.vx, f.homeRouter, f.homeLAN)

	j, err := journal.Open(f.journal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	f.s = &session{b: &Backend{}, nl: f.h, endpoint: bridgeAddr,
		v6: plan.FullIPv6{Local: local}, spec: daemon.Spec{Network: "n1", Mode: plan.Full, LocalIPv6: local, Journal: j}}
	if err := f.s.installPin(netlink.Route{LinkIndex: f.phys.Attrs().Index}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fullIPv6Host) veth(t *testing.T, name, peer string) (netlink.Link, netlink.Link) {
	t.Helper()
	if err := f.h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: peer}); err != nil {
		t.Fatal(err)
	}
	var out [2]netlink.Link
	for i, n := range []string{name, peer} {
		// The far end hears its own multicast, so only the host's end takes advertisements.
		for conf, v := range map[string]string{"accept_dad": "0", "accept_ra": []string{"2", "0"}[i]} {
			if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+n+"/"+conf, []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		l, err := f.h.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.h.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		out[i] = l
	}
	return out[0], out[1]
}

func (f *fullIPv6Host) neighbour(t *testing.T, dev netlink.Link, ip netip.Addr, at netlink.Link) {
	t.Helper()
	family := netlink.FAMILY_V6
	if ip.Is4() {
		family = netlink.FAMILY_V4
	}
	if err := f.h.NeighSet(&netlink.Neigh{LinkIndex: dev.Attrs().Index, Family: family, State: netlink.NUD_PERMANENT,
		IP: ip.AsSlice(), HardwareAddr: at.Attrs().HardwareAddr}); err != nil {
		t.Fatal(err)
	}
}

func (f *fullIPv6Host) advertiseAndAwaitRoutes(t *testing.T) {
	t.Helper()
	sendRA(t, f.attacker, 0, advertisedUp...)
	for _, dst := range []netip.Addr{outside, outsideHigh} {
		waitFor(t, "the advertised route to "+dst.String(), func() bool {
			rs, err := f.h.RouteGet(dst.AsSlice())
			return err == nil && len(rs) > 0 && rs[0].LinkIndex == f.phys.Attrs().Index
		})
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func captures(t *testing.T, at netlink.Link, dst netip.Addr, nextHeader byte, send func()) bool {
	t.Helper()
	ethertype, header, protoAt, dstAt := uint16(unix.ETH_P_IPV6), 40, 6, 24
	if dst.Is4() {
		ethertype, header, protoAt, dstAt = unix.ETH_P_IP, 20, 9, 16
	}
	proto := bits.ReverseBytes16(ethertype) // network byte order
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: at.Attrs().Index}); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 50_000}); err != nil {
		t.Fatal(err)
	}
	send()
	buf := make([]byte, 2048)
	for end := time.Now().Add(400 * time.Millisecond); time.Now().Before(end); {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if n >= header && buf[protoAt] == nextHeader && bytes.Equal(buf[dstAt:header], dst.AsSlice()) {
			return true
		}
	}
	return false
}

func (f *fullIPv6Host) reaches(t *testing.T, dst netip.Addr, at netlink.Link) bool {
	t.Helper()
	return captures(t, at, dst, unix.IPPROTO_UDP, func() {
		to := &net.UDPAddr{IP: dst.AsSlice(), Port: 40404}
		if dst.IsLinkLocalUnicast() {
			to.Zone = f.phys.Attrs().Name
		}
		if c, err := net.DialUDP("udp6", nil, to); err == nil {
			_, _ = c.Write([]byte("probe"))
			_ = c.Close()
		}
	})
}

func (f *fullIPv6Host) answersNeighbour(t *testing.T, dst netip.Addr) bool {
	t.Helper()
	return captures(t, f.attacker, dst, unix.IPPROTO_ICMPV6, func() {
		c, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_, _ = c.IPv6PacketConn().WriteTo(append([]byte{136, 0, 0, 0, 0x40, 0, 0, 0}, dst.AsSlice()...),
			&ipv6.ControlMessage{HopLimit: 255, IfIndex: f.phys.Attrs().Index}, &net.IPAddr{IP: dst.AsSlice()})
	})
}

func (f *fullIPv6Host) wantBlocked(t *testing.T) {
	t.Helper()
	for _, dst := range []netip.Addr{outside, outsideHigh} {
		if f.reaches(t, dst, f.attacker) {
			t.Errorf("a datagram to %s left through the physical network", dst)
		}
	}
}

func (f *fullIPv6Host) wantExempt(t *testing.T) {
	t.Helper()
	for what, dst := range map[string]netip.Addr{"the Bridge endpoint": bridgeAddr, "a link-local neighbour": neighbourLL} {
		if !f.reaches(t, dst, f.attacker) {
			t.Errorf("%s is blocked", what)
		}
	}
	if !f.answersNeighbour(t, outside) {
		t.Error("a router with a global address gets no neighbour advertisement")
	}
	for _, own := range []string{"::1", "2001:db8:1::2"} {
		l, err := net.ListenPacket("udp6", net.JoinHostPort(own, "0"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("udp6", l.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, werr := c.Write([]byte("probe"))
		_ = l.SetReadDeadline(time.Now().Add(time.Second))
		_, _, rerr := l.ReadFrom(make([]byte, 16))
		_, _ = c.Close(), l.Close()
		if werr != nil || rerr != nil {
			t.Errorf("loopback to %s: write %v, read %v", own, werr, rerr)
		}
	}
}

func (f *fullIPv6Host) route(t *testing.T) {
	t.Helper()
	if err := f.s.routeIPv6(); err != nil {
		t.Fatal(err)
	}
}

func TestNetlinkFullIPv6BlockHoldsAgainstMoreSpecificAdvertisedRoutes(t *testing.T) {
	f := newFullIPv6Host(t, plan.BlockIPv6)
	f.route(t)
	f.advertiseAndAwaitRoutes(t)
	f.wantBlocked(t)
	f.wantExempt(t)

	// The process is gone: only the journal file is left to undo the block.
	_ = f.s.spec.Journal.Close()
	j, err := journal.Open(f.journal)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	undo := func(op journal.Op) error { return (&Backend{}).Undo(t.Context(), op) }
	ops := j.Pending()
	if err := j.Replay(undo); err != nil {
		t.Fatal(err)
	}
	if !f.reaches(t, outside, f.attacker) {
		t.Error("IPv6 is still blocked after the journal was undone")
	}
	for _, op := range ops {
		if err := undo(op); err != nil {
			t.Errorf("undoing %s twice: %v", op.Kind, err)
		}
	}
}

func TestNetlinkFullIPv6ThroughTheHomeLANHoldsAgainstMoreSpecificAdvertisedRoutes(t *testing.T) {
	for _, local := range []plan.LocalIPv6{plan.BlockIPv6, plan.AllowIPv6} {
		t.Run(string(local), func(t *testing.T) {
			f := newFullIPv6Host(t, local)
			sendRA(t, f.homeLAN, 1800)
			waitFor(t, "the home LAN router", func() bool {
				f.route(t)
				return f.s.v6.Router() == f.homeRouter
			})
			f.advertiseAndAwaitRoutes(t)
			f.route(t)
			f.wantBlocked(t)
			f.wantExempt(t)
			if !f.reaches(t, homeLANHost, f.homeLAN) {
				t.Error("IPv6 through the home LAN is blocked")
			}
		})
	}
}

func TestNetlinkFullIPv6AllowLeavesLocalIPv6Alone(t *testing.T) {
	f := newFullIPv6Host(t, plan.AllowIPv6)
	f.route(t)
	f.advertiseAndAwaitRoutes(t)
	if !f.reaches(t, outside, f.attacker) {
		t.Error("local IPv6 is blocked")
	}
}

func TestNetlinkFullIPv6BlockComesBackAfterAnotherToolFlushesTheFirewall(t *testing.T) {
	f := newFullIPv6Host(t, plan.BlockIPv6)
	f.route(t)
	f.advertiseAndAwaitRoutes(t)
	pending := len(f.s.spec.Journal.Pending())
	c, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	c.FlushRuleset()
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if !f.reaches(t, outside, f.attacker) {
		t.Fatal("the flush did not open the block")
	}
	f.route(t)
	f.wantBlocked(t)
	if got := len(f.s.spec.Journal.Pending()); got != pending {
		t.Errorf("%d journalled changes, want %d", got, pending)
	}
}
