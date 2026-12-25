//go:build linux

package linux

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// as sends one packet to dst from a new thread running as uid, which only that thread changes to.
func as(t *testing.T, uid int, network string, src int, dst netip.AddrPort) {
	t.Helper()
	ns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked, so the thread ends with the goroutine
		if err := unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err != nil {
			t.Error(err)
			return
		}
		if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, uintptr(uid), uintptr(uid), uintptr(uid)); e != 0 {
			t.Error(e)
			return
		}
		var zone uint32
		if i, err := net.InterfaceByName(dst.Addr().Zone()); err == nil {
			zone = uint32(i.Index)
		}
		family, sa := unix.AF_INET6, unix.Sockaddr(&unix.SockaddrInet6{Port: int(dst.Port()), Addr: dst.Addr().As16(), ZoneId: zone})
		if dst.Addr().Is4() {
			family, sa = unix.AF_INET, &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()}
		}
		kind := unix.SOCK_DGRAM
		if network == "tcp" {
			kind = unix.SOCK_STREAM | unix.SOCK_NONBLOCK
		}
		fd, err := unix.Socket(family, kind, 0)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = unix.Close(fd) }()
		if src != 0 {
			from := unix.Sockaddr(&unix.SockaddrInet6{Port: src})
			if family == unix.AF_INET {
				from = &unix.SockaddrInet4{Port: src}
			}
			if err := unix.Bind(fd, from); err != nil {
				t.Error(err)
				return
			}
		}
		// A dropped packet fails the call with EPERM.
		if network == "tcp" {
			_ = unix.Connect(fd, sa)
			return
		}
		_ = unix.Sendto(fd, []byte("x"), 0, sa)
	}()
	<-done
}

func TestNetlinkHoldLetsOnlyReconnectingThrough(t *testing.T) {
	f := newFullIPv6Host(t, plan.AllowIPv6)
	b := &Backend{}
	other4 := netip.MustParseAddr("192.0.2.9")
	admin4, dns4, bridge4 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	f.ipv4(t, "192.0.2.100/24", admin4, dns4, bridge4, other4)

	if err := f.h.RouteAdd(&netlink.Route{LinkIndex: f.phys.Attrs().Index, Dst: hostNet(outside.AsSlice())}); err != nil {
		t.Fatal(err)
	}

	bridge := netip.AddrPortFrom(bridge4, 51820)
	h := daemon.Hold{
		Bridge:      bridge,
		Admin:       []netip.AddrPort{netip.AddrPortFrom(admin4, 443)},
		Nameservers: []netip.AddrPort{netip.AddrPortFrom(dns4, 53), netip.AddrPortFrom(neighbourLL.WithZone("phys0"), 53)},
	}
	const nobody = 65534
	type packet struct {
		uid     int
		network string
		src     int
		dst     netip.AddrPort
	}
	leaves := func(p packet) bool {
		proto := byte(unix.IPPROTO_UDP)
		if p.network == "tcp" {
			proto = unix.IPPROTO_TCP
		}
		return captures(t, f.attacker, p.dst.Addr(), proto, func() { as(t, p.uid, p.network, p.src, p.dst) })
	}
	at := netip.AddrPortFrom
	blocked := []packet{
		{0, "udp", 0, at(other4, 4000)}, {nobody, "udp", 0, at(other4, 4000)}, {nobody, "tcp", 0, at(other4, 443)},
		{nobody, "udp", 0, at(outside, 4000)}, {0, "tcp", 0, at(outside, 443)},
		{nobody, "udp", 0, at(dns4, 53)}, {nobody, "tcp", 0, at(admin4, 443)}, {0, "tcp", 0, at(admin4, 80)},
		{0, "udp", 0, at(other4, 53)}, {0, "udp", 0, at(outside, 53)}, {0, "tcp", 0, at(bridge4, 51820)},
	}
	open := []packet{
		{nobody, "udp", 0, bridge}, {0, "tcp", 0, at(admin4, 443)}, {0, "udp", 0, at(dns4, 53)}, {0, "tcp", 0, at(dns4, 53)},
		{0, "udp", 68, at(other4, 67)}, {0, "udp", 546, at(outside, 547)},
	}
	for _, p := range blocked {
		if !leaves(p) {
			t.Fatalf("setup: %v does not leave without a block", p)
		}
	}
	if err := b.Hold(t.Context(), h, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Release(t.Context()) })
	for _, p := range blocked {
		if leaves(p) {
			t.Errorf("%v left while blocked", p)
		}
	}
	for _, p := range open {
		if !leaves(p) {
			t.Errorf("%v was blocked", p)
		}
	}
	if !f.answersNeighbour(t, neighbourLL) {
		t.Error("neighbour discovery was blocked")
	}

	// A later attempt finds the Bridge elsewhere.
	h.Bridge = at(other4, 51820)
	if err := b.Hold(t.Context(), h, nil); err != nil {
		t.Fatal(err)
	}
	if leaves(packet{0, "udp", 0, bridge}) || !leaves(packet{0, "udp", 0, h.Bridge}) {
		t.Error("the block did not follow the Bridge")
	}

	for range 2 {
		if err := b.Release(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range blocked {
		if !leaves(p) {
			t.Errorf("%v is still blocked", p)
		}
	}
}

func (f *fullIPv6Host) ipv4(t *testing.T, own string, others ...netip.Addr) {
	t.Helper()
	for _, a := range others {
		f.neighbour(t, f.phys, a, f.attacker)
	}
	ip, n, err := net.ParseCIDR(own)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip
	if err := f.h.AddrAdd(f.phys, &netlink.Addr{IPNet: n}); err != nil {
		t.Fatal(err)
	}
}

func TestNameserversSkipLocalStubs(t *testing.T) {
	p := filepath.Join(t.TempDir(), "resolv.conf")
	conf := "# comment\nsearch example.com\nnameserver 127.0.0.53\nnameserver 192.0.2.2\nnameserver fe80::1%eth0\nnameserver nonsense\n"
	if err := os.WriteFile(p, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	got := (&Backend{ResolvConf: p}).Nameservers(t.Context())
	if want := "[192.0.2.2:53 [fe80::1%eth0]:53]"; fmt.Sprint(got) != want {
		t.Fatalf("got %v, want %s", got, want)
	}
}
