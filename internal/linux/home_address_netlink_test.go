//go:build linux

package linux

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"github.com/applied-chaos/lanroam/internal/plan"
)

type homePrefix struct {
	prefix           string
	valid, preferred uint32
}

type homeLAN struct {
	h       *netlink.Handle
	s       *session
	vx, lan netlink.Link
	router  netip.Addr
}

func newHomeLAN(t *testing.T, mode plan.Mode) *homeLAN {
	t.Helper()
	h := netnsHandle(t)
	// Some distributions accept advertised routes on every interface.
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/default/accept_ra_rt_info_max_plen", []byte("64"), 0o644)
	if err := h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: VXLANInterface}, PeerName: "lan"}); err != nil {
		t.Fatal(err)
	}
	r := &homeLAN{h: h, s: subnetSession(t, h)}
	r.s.spec.Mode = mode
	r.vx, _ = h.LinkByName(VXLANInterface)
	r.lan, _ = h.LinkByName("lan")
	for _, n := range []string{VXLANInterface, "lan"} {
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+n+"/accept_dad", []byte("0"), 0o644)
	}
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/lan/accept_ra", []byte("0"), 0o644)
	r.s.followRouterAdverts(r.vx)
	t.Cleanup(func() {
		if r.s.ra != nil {
			_ = r.s.ra.Close()
		}
	})
	for _, l := range []netlink.Link{r.vx, r.lan} {
		if err := h.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	r.router = linkLocal(t, h, r.lan)
	linkLocal(t, h, r.vx)
	return r
}

// advertise sends prefixes as on-link and autonomous, with a route option for 2000::/4.
func (r *homeLAN) advertise(t *testing.T, prefixes ...homePrefix) {
	t.Helper()
	c, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ra := append([]byte{134, 0, 0, 0, 64, 0, 7, 8}, make([]byte, 8)...)
	for _, hp := range prefixes {
		p := netip.MustParsePrefix(hp.prefix)
		ra = append(ra, 3, 4, byte(p.Bits()), 0xc0)
		ra = binary.BigEndian.AppendUint32(ra, hp.valid)
		ra = binary.BigEndian.AppendUint32(ra, hp.preferred)
		ra = append(ra, 0, 0, 0, 0)
		ra = append(ra, p.Addr().AsSlice()...)
	}
	ra = append(ra, 24, 2, 4, 0, 0, 0, 7, 8, 0x20, 0, 0, 0, 0, 0, 0, 0)
	cm := &ipv6.ControlMessage{HopLimit: 255, IfIndex: r.lan.Attrs().Index}
	if _, err := c.IPv6PacketConn().WriteTo(ra, cm, &net.IPAddr{IP: net.ParseIP("ff02::1"), Zone: "lan"}); err != nil {
		t.Fatal(err)
	}
}

func (r *homeLAN) address(prefix string) (netlink.Addr, bool) {
	as, _ := r.h.AddrList(r.vx, netlink.FAMILY_V6)
	for _, a := range as {
		if netip.MustParsePrefix(prefix).Contains(netipAddr(a.IP)) {
			return a, true
		}
	}
	return netlink.Addr{}, false
}

func (r *homeLAN) reaches(a netip.Addr) bool {
	rs, err := r.h.RouteGet(a.AsSlice())
	return err == nil && len(rs) > 0 && rs[0].LinkIndex == r.vx.Attrs().Index
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(4 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}

func TestNetlinkHugeAdvertisedPrefixesAreIgnoredAndHomeOnesUsed(t *testing.T) {
	const home = "2001:db8:5:1::/64"
	for _, mode := range []plan.Mode{plan.Subnet, plan.Full} {
		t.Run(string(mode), func(t *testing.T) {
			r := newHomeLAN(t, mode)
			r.advertise(t, homePrefix{"2000::/3", 7200, 7200}, homePrefix{"2001:db8::/32", 7200, 7200}, homePrefix{home, 7200, 1800})
			waitUntil(t, "a home address", func() bool { _, ok := r.address(home); return ok })
			if got := r.s.globalIPv6(); !netip.MustParsePrefix(home).Contains(netip.MustParseAddr(got)) {
				t.Errorf("home IPv6 %q", got)
			}
			waitUntil(t, "the home route", func() bool { return hasRoute(r.h, r.vx, netip.MustParsePrefix(home)) })
			rs, _ := r.h.RouteList(r.vx, netlink.FAMILY_V6)
			var hasDefault bool
			for _, route := range rs {
				if isDefault(route.Dst) {
					hasDefault = true
				} else if ones, _ := route.Dst.Mask.Size(); ones < 64 && !route.Dst.IP.IsMulticast() {
					t.Errorf("advertised range routed into the tunnel: %s", route.Dst)
				}
			}
			if hasDefault != (mode == plan.Full) {
				t.Errorf("default route %v in %s mode", hasDefault, mode)
			}
		})
	}
}

func TestNetlinkHomeIPv6FollowsRenewalAndExpiry(t *testing.T) {
	const home = "2001:db8:5:1::/64"
	r := newHomeLAN(t, plan.Subnet)
	r.advertise(t, homePrefix{home, 2, 2})
	waitUntil(t, "a home address", func() bool { _, ok := r.address(home); return ok })
	first, _ := r.address(home)
	r.advertise(t, homePrefix{home, 9000, 9000})
	waitUntil(t, "the renewal", func() bool { a, _ := r.address(home); return a.ValidLft > 8000 })
	time.Sleep(2500 * time.Millisecond)
	if a, ok := r.address(home); !ok || !a.IP.Equal(first.IP) || !hasRoute(r.h, r.vx, netip.MustParsePrefix(home)) {
		t.Fatalf("renewed address %v, want %v", a.IP, first.IP)
	}
	r.advertise(t, homePrefix{home, 0, 0})
	waitUntil(t, "the withdrawal", func() bool { a, ok := r.address(home); return ok && a.PreferedLft == 0 && a.ValidLft <= 7200 })

	const brief = "2001:db8:5:2::/64"
	r.advertise(t, homePrefix{brief, 1, 1})
	waitUntil(t, "a brief address", func() bool { _, ok := r.address(brief); return ok })
	neighbour := netip.MustParsePrefix(brief).Addr().Next()
	if !r.reaches(neighbour) {
		t.Fatalf("no route to %s", neighbour)
	}
	// The kernel may list an expired route for another 30 seconds, but does not use it.
	waitUntil(t, "expiry", func() bool {
		_, ok := r.address(brief)
		return !ok && !r.reaches(neighbour)
	})
}

func TestNetlinkAdvertisedAddressesAreCapped(t *testing.T) {
	r := newHomeLAN(t, plan.Subnet)
	for i := range 2 * maxHomeAddresses {
		r.advertise(t, homePrefix{netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, 9, 0, byte(i)}).String() + "/64", 7200, 7200})
	}
	time.Sleep(500 * time.Millisecond)
	as, _ := r.h.AddrList(r.vx, netlink.FAMILY_V6)
	var global int
	for _, a := range as {
		if a.IP.IsGlobalUnicast() {
			global++
		}
	}
	if global != maxHomeAddresses {
		t.Errorf("%d addresses, want %d", global, maxHomeAddresses)
	}
}
