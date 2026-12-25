package plan

import (
	"fmt"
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

const (
	// MinLeasePrefix is the largest home LAN accepted: 65,534 hosts, as 192.168.0.0/16 set-ups use.
	MinLeasePrefix = 16
	MaxLeasePrefix = 30
)

var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// CheckLease refuses a lease subnet no home LAN needs, so a rogue DHCP server cannot draw in other traffic.
func CheckLease(subnet netip.Prefix) error {
	if subnet.Bits() < MinLeasePrefix {
		return fmt.Errorf("the home LAN's DHCP server gave the range %s, which is larger than /%d", subnet, MinLeasePrefix)
	}
	if a := subnet.Addr(); !a.IsPrivate() && !sharedAddresses.Contains(a) {
		return fmt.Errorf("the home LAN's DHCP server gave the range %s, which is not a private range", subnet)
	}
	return nil
}

// LeaseSubnet returns the subnet of addr under a dotted-quad mask, or false if the mask is empty, not contiguous or
// longer than MaxLeasePrefix, or addr cannot be a host address in that subnet. CheckLease says if it is acceptable.
func LeaseSubnet(addr, mask netip.Addr) (netip.Prefix, bool) {
	if !addr.Is4() || !mask.Is4() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Prefix{}, false
	}
	m := mask.As4()
	ones, _ := net.IPMask(m[:]).Size()
	if ones == 0 || ones > MaxLeasePrefix {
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
