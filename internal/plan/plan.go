// Package plan decides which routes and DNS a connected Device installs, and parses the macOS tools' output it depends on.
package plan

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Mode is how much traffic goes through the Network.
type Mode string

const (
	// Full sends all IPv4 traffic through the Network.
	Full Mode = "full"
	// Subnet sends only the LAN and any extra routes.
	Subnet Mode = "subnet"
)

// Valid reports whether m is a known mode.
func (m Mode) Valid() bool { return m == Full || m == Subnet }

// UnmarshalText rejects anything but "", full and subnet, so decoded modes need no re-check.
func (m *Mode) UnmarshalText(b []byte) error {
	if v := Mode(b); v != "" && !v.Valid() {
		return fmt.Errorf("mode must be %q or %q", Full, Subnet)
	}
	*m = Mode(b)
	return nil
}

// ErrNoPhysicalGateway means the Bridge endpoint needs pinning but no default route off the tunnel exists.
var ErrNoPhysicalGateway = errors.New("no physical default gateway to pin the WireGuard endpoint to")

// NextHop is a gateway or an interface, never both.
type NextHop struct {
	Gateway   netip.Addr
	Interface string
}

// Route is a destination and where it goes.
type Route struct {
	Dest netip.Prefix
	Via  NextHop
}

// DNS is the resolver installed while connected. Primary replaces the system default; otherwise it serves only Domains.
type DNS struct {
	Primary bool
	Servers []netip.Addr
	Domains []string
	Search  []string
}

// Scutil renders the scutil script that sets this resolver at key.
func (d DNS) Scutil(key string) string {
	domains := d.Domains
	if d.Primary {
		domains = []string{`""`}
	}
	var b strings.Builder
	b.WriteString("d.init\nd.add ServerAddresses *")
	for _, s := range d.Servers {
		b.WriteString(" " + s.String())
	}
	b.WriteString("\nd.add SupplementalMatchDomains * " + strings.Join(domains, " ") + "\n")
	if d.Primary && len(d.Search) > 0 {
		b.WriteString("d.add SearchDomains * " + strings.Join(d.Search, " ") + "\n")
	}
	b.WriteString("set " + key + "\n")
	return b.String()
}

// Input is everything Make needs.
type Input struct {
	Mode            Mode
	Routes          []netip.Prefix // extra routes through the LAN's routers, Subnet mode only
	Lease           Lease
	HostInterface   string
	Endpoints       []netip.Addr // Bridge endpoints that must keep going via the physical network
	PhysicalGateway netip.Addr
}

// Plan is what to add once a lease is held.
type Plan struct {
	Routes []Route
	Pins   []Route
	// IPv6 are Subnet-mode prefixes for the LAN's IPv6 router, which is only known once its advertisement arrives.
	IPv6 []netip.Prefix
	DNS  *DNS
}

// Make plans the routes, endpoint pins and DNS for a lease.
func Make(in Input) (Plan, error) {
	var via, v6 []netip.Prefix
	switch in.Mode {
	case Full:
		via = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	default:
		for _, r := range in.Routes {
			if r.Addr().Is6() {
				v6 = append(v6, r.Masked())
			} else {
				via = append(via, r.Masked())
			}
		}
	}
	planned := append([]netip.Prefix{in.Lease.Subnet}, via...)

	var pins []Route
	for _, ep := range in.Endpoints {
		for _, p := range planned {
			if p.Contains(ep) {
				if !in.PhysicalGateway.IsValid() {
					return Plan{}, ErrNoPhysicalGateway
				}
				pins = append(pins, Route{netip.PrefixFrom(ep, 32), NextHop{Gateway: in.PhysicalGateway}})
				break
			}
		}
	}

	p := Plan{Pins: pins, IPv6: v6, Routes: []Route{{in.Lease.Subnet, NextHop{Interface: in.HostInterface}}}}
	for _, v := range via {
		p.Routes = append(p.Routes, Route{v, NextHop{Gateway: in.Lease.Router}})
	}
	if len(in.Lease.DNS) > 0 {
		var domains []string
		if in.Lease.Domain != "" {
			domains = append(domains, in.Lease.Domain)
		}
		switch {
		case in.Mode == Full:
			d := DNS{Primary: true, Servers: in.Lease.DNS, Search: domains}
			p.DNS = &d
		case len(domains) > 0:
			p.DNS = &DNS{Servers: in.Lease.DNS, Domains: domains}
		}
	}
	return p, nil
}
