package plan

import (
	"net/netip"
	"strconv"
	"strings"
)

// Lease is a DHCP lease as reported by `ipconfig getpacket`.
type Lease struct {
	Address netip.Addr
	Subnet  netip.Prefix
	Router  netip.Addr
	DNS     []netip.Addr
	Domain  string
}

// ParseLease reads `ipconfig getpacket` output; it fails without an address, mask and router.
func ParseLease(out string) (Lease, bool) {
	f := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, " = "); ok {
			f[strings.TrimSpace(k)] = v
		} else if k, v, ok := strings.Cut(line, "): "); ok {
			name, _, _ := strings.Cut(k, " (")
			f[strings.TrimSpace(name)] = v
		}
	}
	ips := func(key string) []netip.Addr {
		var out []netip.Addr
		for _, s := range strings.Split(strings.Trim(f[key], "{} "), ",") {
			if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && a.Is4() {
				out = append(out, a)
			}
		}
		return out
	}
	addr, err := netip.ParseAddr(f["yiaddr"])
	mask, merr := netip.ParseAddr(f["subnet_mask"])
	routers := ips("router")
	if err != nil || merr != nil || !addr.Is4() || !mask.Is4() || len(routers) == 0 {
		return Lease{}, false
	}
	subnet, ok := LeaseSubnet(addr, mask)
	if !ok {
		return Lease{}, false
	}
	domain, _ := LeaseDomain(f["domain_name"])
	return Lease{Address: addr, Subnet: subnet, Router: routers[0], DNS: ips("domain_name_server"), Domain: domain}, true
}

// SystemRoute is one row of the IPv4 routing table.
type SystemRoute struct {
	Dest      netip.Prefix
	Interface string
	Gateway   netip.Addr // zero for link routes
	Metric    int
}

// ParseRoutes reads `netstat -rn -f inet`, skipping cloned, ARP, interface-scoped and broadcast entries.
func ParseRoutes(out string) []SystemRoute {
	var rs []SystemRoute
	for _, line := range strings.Split(out, "\n") {
		cols := strings.Fields(line)
		if len(cols) < 4 || strings.ContainsAny(cols[2], "WLIb") {
			continue
		}
		dest, ok := parseDest(cols[0])
		if !ok {
			continue
		}
		gw, _ := netip.ParseAddr(cols[1])
		rs = append(rs, SystemRoute{Dest: dest, Interface: cols[3], Gateway: gw})
	}
	return rs
}

func parseDest(s string) (netip.Prefix, bool) {
	if s == "default" {
		return netip.MustParsePrefix("0.0.0.0/0"), true
	}
	addr, bits, hasBits := strings.Cut(s, "/")
	octets := strings.Split(addr, ".")
	if len(octets) > 4 {
		return netip.Prefix{}, false
	}
	n := len(octets)
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	a, err := netip.ParseAddr(strings.Join(octets, "."))
	if err != nil {
		return netip.Prefix{}, false
	}
	prefix := n * 8
	if hasBits {
		var err error
		if prefix, err = strconv.Atoi(bits); err != nil {
			return netip.Prefix{}, false
		}
	}
	p, err := a.Prefix(prefix)
	return p, err == nil
}

// PhysicalGateway is the default gateway that is not one of our feth interfaces.
func PhysicalGateway(rs []SystemRoute) netip.Addr {
	for _, r := range rs {
		if r.Dest.Bits() == 0 && !strings.HasPrefix(r.Interface, "feth") {
			return r.Gateway
		}
	}
	return netip.Addr{}
}
