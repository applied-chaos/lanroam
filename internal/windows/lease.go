package windows

import (
	"net/netip"
	"strings"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// parseLease reads the values Windows' DHCP client keeps for an adapter. Servers are separated by spaces or commas.
func parseLease(address, mask, router, servers, domain string) (plan.Lease, bool) {
	a, err := netip.ParseAddr(address)
	m, merr := netip.ParseAddr(mask)
	r, rerr := netip.ParseAddr(router)
	if err != nil || merr != nil || rerr != nil || !r.Is4() || r.IsUnspecified() {
		return plan.Lease{}, false
	}
	subnet, ok := plan.LeaseSubnet(a, m)
	if !ok {
		return plan.Lease{}, false
	}
	l := plan.Lease{Address: a, Subnet: subnet, Router: r}
	for _, s := range strings.FieldsFunc(servers, func(c rune) bool { return c == ' ' || c == ',' }) {
		if d, err := netip.ParseAddr(s); err == nil && d.Is4() {
			l.DNS = append(l.DNS, d)
		}
	}
	l.Domain, _ = plan.LeaseDomain(domain)
	return l, true
}
