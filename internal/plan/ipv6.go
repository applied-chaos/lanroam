package plan

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// LocalIPv6 says what happens to local IPv6 in Full mode when the home LAN has none.
type LocalIPv6 string

const (
	// BlockIPv6 blocks local IPv6 outside the tunnel when the home LAN has none.
	BlockIPv6 LocalIPv6 = "block"
	// AllowIPv6 lets local IPv6 leave through the physical network when the home LAN has none.
	AllowIPv6 LocalIPv6 = "allow"
)

// Valid reports whether v is a known local IPv6 setting.
func (v LocalIPv6) Valid() bool { return v == BlockIPv6 || v == AllowIPv6 }

// UnmarshalText rejects anything but "", block and allow.
func (v *LocalIPv6) UnmarshalText(b []byte) error {
	if s := LocalIPv6(b); s != "" && !s.Valid() {
		return fmt.Errorf("local_ipv6 must be %q or %q", BlockIPv6, AllowIPv6)
	}
	*v = LocalIPv6(b)
	return nil
}

// IPv6BlockPrefixes are the non-link-local IPv6 ranges blocked in Full mode when the home LAN has none:
// global unicast, NAT64 and unique-local, leaving loopback, link-local and multicast open.
var IPv6BlockPrefixes = []netip.Prefix{
	netip.MustParsePrefix("2000::/3"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("fc00::/7"),
}

// IPv6Route is a Full-mode IPv6 default as a /1, so it beats any default without replacing it.
type IPv6Route struct {
	Dest string
	// Probe is an address inside Dest for `route get` checks.
	Probe string
}

var IPv6Default = []IPv6Route{{"::/1", "2000::1"}, {"8000::/1", "8000::1"}}

// NDPRouters returns default routers from `ndp -rn` on iface, as scoped link-local addresses.
func NDPRouters(out, iface string) []string {
	var rs []string
	for _, line := range strings.Split(out, "\n") {
		if c := strings.Fields(line); len(c) >= 2 && c[1] == "if="+iface+"," {
			rs = append(rs, c[0])
		}
	}
	return rs
}

// NDPAdvertisers returns routers in `ndp -pn` that advertised the on-link prefix containing address.
func NDPAdvertisers(out, address, iface string) []string {
	addr, err := netip.ParseAddr(strings.SplitN(address, "%", 2)[0])
	if err != nil {
		return nil
	}
	var found []string
	matching := false
	for _, line := range strings.Split(out, "\n") {
		c := strings.Fields(line)
		switch {
		case !strings.HasPrefix(line, " ") && len(c) >= 2 && strings.Contains(c[0], "/"):
			p, err := netip.ParsePrefix(c[0])
			matching = err == nil && c[1] == "if="+iface && p.Contains(addr)
		case matching && strings.HasPrefix(line, "    ") && len(c) > 0 && strings.HasPrefix(c[0], "fe80:"):
			found = append(found, c[0])
		}
	}
	return found
}

func stableIPv6(out string) []string {
	var as []string
	for _, line := range strings.Split(out, "\n") {
		c := strings.Fields(line)
		if len(c) < 2 || c[0] != "inet6" || strings.HasPrefix(c[1], "fe80:") {
			continue
		}
		temporary := false
		for _, w := range c {
			temporary = temporary || w == "temporary"
		}
		if !temporary {
			as = append(as, c[1])
		}
	}
	return as
}

var ula = netip.MustParsePrefix("fc00::/7")

func isULA(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && ula.Contains(a)
}

// GlobalIPv6 is the first public, non-temporary IPv6 address in `ifconfig <iface>` output, or "".
func GlobalIPv6(out string) string {
	for _, a := range stableIPv6(out) {
		if !isULA(a) {
			return a
		}
	}
	return ""
}

// ULAIPv6 is the first unique-local non-temporary IPv6 address, or "".
func ULAIPv6(out string) string {
	for _, a := range stableIPv6(out) {
		if isULA(a) {
			return a
		}
	}
	return ""
}

// PhysicalRouter is the first default router in `ndp -rn` that is not on one of our feth or system utun interfaces, scoped, or "".
func PhysicalRouter(out string) string {
	for _, line := range strings.Split(out, "\n") {
		c := strings.Fields(line)
		if len(c) < 2 || !strings.HasPrefix(c[1], "if=") {
			continue
		}
		if dev := strings.TrimSuffix(c[1][3:], ","); !strings.HasPrefix(dev, "feth") && !strings.HasPrefix(dev, "utun") {
			return c[0]
		}
	}
	return ""
}

// RouterAdvertLifetime is the router lifetime of an ICMPv6 Router Advertisement (RFC 4861 section 4.2) received
// with hopLimit. False when msg is not a valid RA; a hop limit below 255 means it came from off the link.
func RouterAdvertLifetime(msg []byte, hopLimit int) (time.Duration, bool) {
	if len(msg) < 16 || msg[0] != 134 || msg[1] != 0 || hopLimit != 255 {
		return 0, false
	}
	return time.Duration(binary.BigEndian.Uint16(msg[6:8])) * time.Second, true
}
