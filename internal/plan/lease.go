package plan

import (
	"net"
	"net/netip"
	"strings"
)

// Prefix bounds a lease subnet must fall within; anything shorter could swallow existing routes.
const (
	MinLeasePrefix = 8
	MaxLeasePrefix = 30
)

// LeaseSubnet returns the subnet of addr under a dotted-quad mask, or false if the mask is not contiguous or
// its prefix is outside MinLeasePrefix..MaxLeasePrefix.
func LeaseSubnet(addr, mask netip.Addr) (netip.Prefix, bool) {
	if !addr.Is4() || !mask.Is4() {
		return netip.Prefix{}, false
	}
	m := mask.As4()
	ones, size := net.IPMask(m[:]).Size()
	if size == 0 || ones < MinLeasePrefix || ones > MaxLeasePrefix {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones).Masked(), true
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
