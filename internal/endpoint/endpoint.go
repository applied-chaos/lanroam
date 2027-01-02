// Package endpoint is a Bridge's WireGuard endpoint as Admin gives it: an IP or a DNS name, and a port.
package endpoint

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// HostPort is a validated host:port; the host is an IP literal or a DNS name.
type HostPort struct {
	host string
	port uint16
}

var label = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func Parse(s string) (HostPort, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return HostPort{}, fmt.Errorf("bridge endpoint %q: %w", s, err)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return HostPort{}, fmt.Errorf("bridge endpoint %q: invalid port: %w", s, err)
	}
	if p == 0 || strconv.FormatUint(p, 10) != port {
		return HostPort{}, fmt.Errorf("bridge endpoint %q: invalid port", s)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return HostPort{}, fmt.Errorf("bridge endpoint %q: an address with a zone only means something on one computer", s)
		}
		return HostPort{a.String(), uint16(p)}, nil
	}
	if !ValidDNSName(host) {
		return HostPort{}, fmt.Errorf("bridge endpoint %q: invalid host", s)
	}
	return HostPort{host, uint16(p)}, nil
}

// ValidDNSName reports whether s is a DNS name of letters, digits and inner hyphens.
func ValidDNSName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}

func (h HostPort) String() string { return net.JoinHostPort(h.host, strconv.Itoa(int(h.port))) }

// Lookup finds a host's addresses.
type Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

// SystemLookup asks the system's resolver.
func SystemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// Resolve returns the address to dial, looking up a name and preferring IPv4.
func (h HostPort) Resolve(ctx context.Context) (netip.AddrPort, error) {
	return h.ResolveWith(ctx, SystemLookup)
}

// ResolveWith is Resolve with names looked up by lookup.
func (h HostPort) ResolveWith(ctx context.Context, lookup Lookup) (netip.AddrPort, error) {
	if a, err := netip.ParseAddr(h.host); err == nil {
		return netip.AddrPortFrom(a, h.port), nil
	}
	addrs, err := lookup(ctx, h.host)
	if err == nil && len(addrs) == 0 {
		err = errors.New("it has no addresses")
	}
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("cannot resolve the Bridge endpoint %q: %w", h.host, err)
	}
	return netip.AddrPortFrom(pick(addrs), h.port), nil
}

// pick takes the first IPv4 address, else the first address: a dual-stack Bridge keeps the IPv4 underlay.
func pick(addrs []netip.Addr) netip.Addr {
	for _, a := range addrs {
		if a.Unmap().Is4() {
			return a.Unmap()
		}
	}
	return addrs[0]
}
