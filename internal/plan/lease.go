package plan

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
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

// OutsideLANsError is a lease that is in none of the home LAN subnets the Bridge reports.
type OutsideLANsError struct {
	Subnet netip.Prefix
	LANs   []netip.Prefix
}

func (e *OutsideLANsError) Error() string {
	lans := make([]string, len(e.LANs))
	for i, p := range e.LANs {
		lans[i] = p.String()
	}
	return fmt.Sprintf("the home LAN's DHCP server gave the range %s, which is not in a subnet the bridge reports (%s): "+
		"check that no other DHCP server, such as a router at a remote bridge site, is answering, "+
		"or try again in a minute if the home LAN was just renumbered", e.Subnet, strings.Join(lans, ", "))
}

// CheckLease refuses a lease subnet no home LAN needs, so a rogue DHCP server cannot draw in other traffic.
// lans are the home LAN subnets the Bridge reports; none means they are not known.
func CheckLease(subnet netip.Prefix, lans []netip.Prefix) error {
	if !subnet.IsValid() || !subnet.Addr().Is4() {
		return fmt.Errorf("the home LAN's DHCP server gave the range %s, which is not IPv4", subnet)
	}
	if subnet.Bits() < MinLeasePrefix {
		return fmt.Errorf("the home LAN's DHCP server gave the range %s, which is larger than /%d", subnet, MinLeasePrefix)
	}
	if a := subnet.Addr(); !a.IsPrivate() && !sharedAddresses.Contains(a) {
		return fmt.Errorf("the home LAN's DHCP server gave the range %s, which is not a private range", subnet)
	}
	within := func(p netip.Prefix) bool { return p.Bits() <= subnet.Bits() && p.Contains(subnet.Addr()) }
	if len(lans) > 0 && !slices.ContainsFunc(lans, within) {
		return &OutsideLANsError{subnet, lans}
	}
	return nil
}

// LeaseSubnet returns the subnet of addr under a dotted-quad mask, or false if the mask is empty, not contiguous or
// longer than MaxLeasePrefix, or addr cannot be a host address in that subnet. CheckLease says if it is acceptable.
func LeaseSubnet(addr, mask netip.Addr) (netip.Prefix, bool) {
	if !addr.Is4() || !mask.Is4() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr == LimitedBroadcast {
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
