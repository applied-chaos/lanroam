// Package plan decides which routes and DNS a connected Device installs.
package plan

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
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

// Input is everything Make needs.
type Input struct {
	Mode            Mode
	Routes          []netip.Prefix // extra routes through the LAN's routers, Subnet mode only
	Lease           Lease
	LANs            []netip.Prefix // see CheckLease
	HostInterface   string
	Endpoints       []netip.Addr // Bridge endpoints that must keep going via the physical network
	PhysicalGateway netip.Addr
}

// Plan is what to add once a lease is held.
type Plan struct {
	Routes []Route
	// IPv6 are Subnet-mode prefixes for the LAN's IPv6 router, which is only known once its advertisement arrives.
	IPv6 []netip.Prefix
	DNS  *DNS
}

// Make plans the routes and DNS for a lease, refusing one without a router or that CheckLease does not accept.
func Make(in Input) (Plan, error) {
	if err := CheckLease(in.Lease.Subnet, in.LANs); err != nil {
		return Plan{}, err
	}
	if r := in.Lease.Router; !r.Is4() || r.IsUnspecified() {
		return Plan{}, errors.New("the home LAN's DHCP server gave no router")
	}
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

	for _, ep := range in.Endpoints {
		if !in.PhysicalGateway.IsValid() && slices.ContainsFunc(planned, func(p netip.Prefix) bool { return p.Contains(ep) }) {
			return Plan{}, ErrNoPhysicalGateway
		}
	}

	p := Plan{IPv6: v6, Routes: []Route{{in.Lease.Subnet, NextHop{Interface: in.HostInterface}}}}
	for _, v := range via {
		p.Routes = append(p.Routes, Route{v, NextHop{Gateway: in.Lease.Router}})
	}
	p.DNS = DNSFor(in.Mode, in.Lease)
	return p, nil
}

// RefusedDomain is the home domain when Subnet mode must not send its names home, or "". Anything on the home LAN that
// answers DHCP could otherwise claim every name under com.
func RefusedDomain(mode Mode, l Lease) string {
	if mode == Full || len(l.DNS) == 0 || !isPublicSuffix(l.Domain) {
		return ""
	}
	return l.Domain
}

func isPublicSuffix(domain string) bool {
	if domain == "" || domain == "home.arpa" { // listed as a suffix, but reserved for home networks
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(domain)
	// An unlisted name such as lan counts as its own suffix, and is the only kind outside ICANN's without a dot.
	return suffix == domain && (icann || strings.Contains(domain, "."))
}

// DNSFor is the resolver a lease gives in mode, or nil when names stay with the local network.
func DNSFor(mode Mode, l Lease) *DNS {
	if len(l.DNS) == 0 {
		return nil
	}
	var domains []string
	if l.Domain != "" {
		domains = []string{l.Domain}
	}
	switch {
	case mode == Full:
		return &DNS{Primary: true, Servers: l.DNS, Search: domains}
	case len(domains) > 0 && RefusedDomain(mode, l) == "":
		return &DNS{Servers: l.DNS, Domains: domains}
	}
	return nil
}
