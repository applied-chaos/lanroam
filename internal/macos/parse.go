package macos

import (
	"math/bits"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// ScutilDNS renders the scutil script that sets resolver d at key.
func ScutilDNS(d plan.DNS, key string) string {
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

// ParseLease reads `ipconfig getpacket` output; it fails without an address, mask and router.
func ParseLease(out string) (plan.Lease, bool) {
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
		return plan.Lease{}, false
	}
	subnet, ok := plan.LeaseSubnet(addr, mask)
	if !ok {
		return plan.Lease{}, false
	}
	domain, _ := plan.LeaseDomain(f["domain_name"])
	return plan.Lease{Address: addr, Subnet: subnet, Router: routers[0], DNS: ips("domain_name_server"), Domain: domain}, true
}

// ParseRoutes reads `netstat -rn -f inet`, skipping cloned, ARP and broadcast entries. Of the interface-scoped ones it keeps
// the physical defaults, last: macOS scopes those while the tunnel is primary.
func ParseRoutes(out string) []plan.SystemRoute {
	rs, scoped := parseRoutes(out)
	return append(rs, scoped...)
}

func parseRoutes(out string) (rs, scopedDefaults []plan.SystemRoute) {
	for _, line := range strings.Split(out, "\n") {
		cols := strings.Fields(line)
		if len(cols) < 4 || strings.ContainsAny(cols[2], "WLb") {
			continue
		}
		dest, ok := parseDest(cols[0])
		if !ok {
			continue
		}
		gw, _ := netip.ParseAddr(cols[1])
		r := plan.SystemRoute{Dest: dest, Interface: cols[3], Gateway: gw, Host: strings.Contains(cols[2], "H")}
		switch {
		case !strings.Contains(cols[2], "I"):
			rs = append(rs, r)
		case isPhysicalDefault(r) && !isVPN(r.Interface):
			scopedDefaults = append(scopedDefaults, r)
		}
	}
	return rs, scopedDefaults
}

type localInterface struct {
	name          string
	subnets       []netip.Prefix // IPv4
	ipv6          []netip.Prefix
	bridgeMembers []string
}

// vmMember is what macOS names the end of a virtual machine's network that joins a bridge.
const vmMember = "vmenet"

func (i localInterface) isVMOnlyBridge() bool {
	return len(i.bridgeMembers) > 0 && !slices.ContainsFunc(i.bridgeMembers, func(m string) bool { return !strings.HasPrefix(m, vmMember) })
}

// parseInterfaces reads `ifconfig -a`.
func parseInterfaces(out string) []localInterface {
	var ifs []localInterface
	for _, line := range strings.Split(out, "\n") {
		if name, _, ok := strings.Cut(line, ": flags="); ok {
			ifs = append(ifs, localInterface{name: name})
			continue
		}
		c := strings.Fields(line)
		if len(ifs) == 0 || len(c) < 2 {
			continue
		}
		last := &ifs[len(ifs)-1]
		switch c[0] {
		case "member:":
			last.bridgeMembers = append(last.bridgeMembers, c[1])
		case "inet6":
			if p, ok := parseInet6(c); ok {
				last.ipv6 = append(last.ipv6, p)
			}
		}
		i := slices.Index(c, "netmask")
		if c[0] != "inet" || i < 0 || i+1 == len(c) {
			continue
		}
		addr, err := netip.ParseAddr(c[1])
		mask, merr := strconv.ParseUint(c[i+1], 0, 32)
		if err != nil || merr != nil {
			continue
		}
		if p, err := addr.Prefix(bits.OnesCount64(mask)); err == nil {
			last.subnets = append(last.subnets, p)
		}
	}
	return ifs
}

func parseInet6(cols []string) (netip.Prefix, bool) {
	i := slices.Index(cols, "prefixlen")
	if i < 0 || i+1 == len(cols) {
		return netip.Prefix{}, false
	}
	addr, err := netip.ParseAddr(cols[1])
	n, nerr := strconv.Atoi(cols[i+1])
	if err != nil || nerr != nil {
		return netip.Prefix{}, false
	}
	p, err := addr.WithZone("").Prefix(n)
	return p, err == nil
}

// ParseRoutes6 is ParseRoutes for `netstat -rn -f inet6`. It also skips link-local routes, which carry a zone.
func ParseRoutes6(out string) []plan.SystemRoute {
	var rs []plan.SystemRoute
	for _, line := range strings.Split(out, "\n") {
		cols := strings.Fields(line)
		if len(cols) < 4 || strings.ContainsAny(cols[2], "WLIb") {
			continue
		}
		dest, err := netip.ParsePrefix(cols[0])
		if a, aerr := netip.ParseAddr(cols[0]); aerr == nil && a.Zone() == "" {
			dest, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil {
			continue
		}
		gw, _ := netip.ParseAddr(cols[1])
		rs = append(rs, plan.SystemRoute{Dest: dest, Interface: cols[3], Gateway: gw, Host: strings.Contains(cols[2], "H")})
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

func isPhysicalDefault(r plan.SystemRoute) bool {
	return r.Dest.Bits() == 0 && r.Gateway.IsValid() && !strings.HasPrefix(r.Interface, "feth")
}

// PhysicalGateway is the default gateway that is not one of our feth interfaces.
func PhysicalGateway(rs []plan.SystemRoute) netip.Addr {
	if i := slices.IndexFunc(rs, isDefault); i >= 0 {
		return rs[i].Gateway
	}
	return netip.Addr{}
}

func isDefault(r plan.SystemRoute) bool {
	return r.Dest.Bits() == 0 && !strings.HasPrefix(r.Interface, "feth")
}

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

var staticRoutes = regexp.MustCompile(`(?m)^classless_static_route \([^)]*\): (.*)$`)

// offersRoute reports whether the DHCP reply in `ipconfig getpacket` output carries a static route to dest.
func offersRoute(out string, dest netip.Prefix) bool {
	m := staticRoutes.FindStringSubmatch(out)
	if m == nil {
		return false
	}
	return slices.ContainsFunc(strings.FieldsFunc(m[1], func(r rune) bool { return strings.ContainsRune("{},; ", r) }), func(f string) bool {
		p, err := netip.ParsePrefix(f)
		return err == nil && p.Masked() == dest
	})
}
