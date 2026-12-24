package plan

import (
	"net"
	"net/netip"
	"strings"
)

// Lease is a DHCP lease held on the tunnel interface.
type Lease struct {
	Address netip.Addr
	Subnet  netip.Prefix
	Router  netip.Addr
	DNS     []netip.Addr
	Domain  string
}

// Prefix bounds a lease subnet must fall within; anything shorter could swallow existing routes.
const (
	MinLeasePrefix = 8
	MaxLeasePrefix = 30
)

// LeaseSubnet returns the subnet of addr under a dotted-quad mask, or false if the mask is not contiguous, its
// prefix is outside MinLeasePrefix..MaxLeasePrefix, or addr cannot be a host address in that subnet.
func LeaseSubnet(addr, mask netip.Addr) (netip.Prefix, bool) {
	if !addr.Is4() || !mask.Is4() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Prefix{}, false
	}
	m := mask.As4()
	ones, size := net.IPMask(m[:]).Size()
	if size == 0 || ones < MinLeasePrefix || ones > MaxLeasePrefix {
		return netip.Prefix{}, false
	}
	p := netip.PrefixFrom(addr, ones).Masked()
	if addr == p.Addr() || addr == lastAddr(p) {
		return netip.Prefix{}, false
	}
	return p, true
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	host := ^uint32(0) >> p.Bits()
	v := (uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// LeaseDomain lowercases s and reports whether it is a DNS name of LDH labels, safe to write to resolver config.
func LeaseDomain(s string) (string, bool) {
	s = strings.ToLower(s)
	if s == "" || len(s) > 253 {
		return "", false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	return s, true
}
