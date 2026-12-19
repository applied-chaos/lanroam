// Package endpoint is a Bridge's WireGuard endpoint as Admin gives it: an IP or a DNS name, and a port.
package endpoint

import (
	"context"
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
	if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
		return HostPort{}, fmt.Errorf("bridge endpoint %q: invalid port", s)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return HostPort{a.String(), uint16(p)}, nil
	}
	if host == "" || len(host) > 253 {
		return HostPort{}, fmt.Errorf("bridge endpoint %q: invalid host", s)
	}
	for l := range strings.SplitSeq(host, ".") {
		if !label.MatchString(l) {
			return HostPort{}, fmt.Errorf("bridge endpoint %q: invalid host", s)
		}
	}
	return HostPort{host, uint16(p)}, nil
}

func (h HostPort) String() string { return net.JoinHostPort(h.host, strconv.Itoa(int(h.port))) }

// AddrPort is the endpoint when its host is an IP literal.
func (h HostPort) AddrPort() (netip.AddrPort, bool) {
	a, err := netip.ParseAddr(h.host)
	return netip.AddrPortFrom(a, h.port), err == nil
}

// Resolve returns the endpoint with its name looked up, preferring IPv4; an IP literal comes back unchanged.
func (h HostPort) Resolve(ctx context.Context) (HostPort, error) {
	if _, ok := h.AddrPort(); ok {
		return h, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h.host)
	if err != nil || len(addrs) == 0 {
		return h, fmt.Errorf("cannot resolve the Bridge endpoint %q: %v", h.host, err)
	}
	return HostPort{pick(addrs).String(), h.port}, nil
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
