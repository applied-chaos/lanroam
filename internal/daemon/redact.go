package daemon

import (
	"encoding/json"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/ipc"
)

const redacted = "<redacted>"

var (
	ipv6Text   = regexp.MustCompile(`[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*`)
	ipv4Text   = regexp.MustCompile(`\d{1,3}(\.\d{1,3}){3}`)
	nameText   = regexp.MustCompile(`[A-Za-z0-9.-]+`)
	jsonString = regexp.MustCompile(`"(\\.|[^"\\])*"`)
)

// bridgeAddresses is every address and name a Bridge is known by.
type bridgeAddresses struct {
	addrs map[netip.Addr]bool // unmapped
	names []string
}

func (b *bridgeAddresses) add(host string) {
	if a, err := netip.ParseAddr(host); err == nil {
		b.addrs[a.Unmap().WithZone("")] = true
		return
	}
	if host = strings.TrimSuffix(host, "."); host != "" {
		b.names = append(b.names, host)
	}
}

func (b *bridgeAddresses) addEndpoint(endpoint string) {
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		b.add(host)
	}
}

// hostRoute reports whether dest is a route to a Bridge alone.
func (b *bridgeAddresses) hostRoute(dest netip.Prefix) bool {
	return dest.IsSingleIP() && b.addrs[dest.Addr().Unmap()]
}

func (b *bridgeAddresses) mask(s string) string {
	s = maskAddrs(s, func(a netip.Addr) bool { return b.addrs[a] })
	return nameText.ReplaceAllStringFunc(s, func(m string) string {
		word := strings.TrimRight(m, ".")
		if slices.ContainsFunc(b.names, func(n string) bool { return strings.EqualFold(n, word) }) {
			return redacted + m[len(word):]
		}
		return m
	})
}

// maskAddrs replaces each IP address in s that hide accepts, however it is spelled.
func maskAddrs(s string, hide func(netip.Addr) bool) string {
	replace := func(m string) string {
		// Punctuation around an address in prose is matched with it.
		core := strings.TrimRight(m, ".")
		for _, c := range []string{core, strings.TrimSuffix(core, ":"), strings.TrimPrefix(core, ":"), strings.Trim(core, ":")} {
			if a, err := netip.ParseAddr(c); err == nil && hide(a.Unmap()) {
				return strings.Replace(m, c, redacted, 1)
			}
		}
		return m
	}
	return ipv4Text.ReplaceAllStringFunc(ipv6Text.ReplaceAllStringFunc(s, replace), replace)
}

func maskAllAddrs(s string) string {
	return maskAddrs(s, func(netip.Addr) bool { return true })
}

// scrub masks the Bridge in every string of v's JSON form, so a field added later is covered too.
func (b *bridgeAddresses) scrub(v any) (json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jsonString.ReplaceAllFunc(raw, func(lit []byte) []byte {
		var s string
		if err := json.Unmarshal(lit, &s); err != nil {
			return lit
		}
		out, err := json.Marshal(b.mask(s))
		if err != nil {
			return lit
		}
		return out
	}), nil
}

func (b *bridgeAddresses) dropRoutes(n *diagNetwork) {
	n.Routes = slices.DeleteFunc(slices.Clone(n.Routes), b.hostRoute)
	n.ActiveRoutes = slices.DeleteFunc(n.ActiveRoutes, func(r ipc.ActiveRoute) bool {
		p, err := netip.ParsePrefix(r.Dest)
		return err == nil && b.hostRoute(p)
	})
}
