package bridge

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// redirect sends one peer's VXLAN traffic to its own tunnel's local port.
type redirect struct {
	from netip.Addr
	to   netip.AddrPort
}

func redirectTo(x *vxlanInfo) redirect { return redirect{x.remote.Addr(), x.local} }

func compareRedirects(a, b redirect) int { return cmp.Or(a.from.Compare(b.from), a.to.Compare(b.to)) }

func redirectsFor(ifs map[string]*ifInfo) map[redirect]bool {
	rs := map[redirect]bool{}
	for name, i := range ifs {
		if ownedTunnel(name, i) && redirectable(i.vxlan.local.Port()) {
			rs[redirectTo(i.vxlan)] = true
		}
	}
	return rs
}

// pfAnchorState is what the kernel has loaded in the anchor.
type pfAnchorState struct {
	rules      BridgeRules
	signatures []string
	redirects  map[redirect]bool
}

func (a pfAnchorState) damaged(ifs map[string]*ifInfo) bool {
	var want []string
	for _, l := range filterRules(a.rules) {
		want = append(want, ruleSignature(l))
	}
	slices.Sort(want)
	return !slices.Equal(a.signatures, want) || !maps.Equal(a.redirects, redirectsFor(ifs))
}

// pfctl fails on an anchor that was never loaded, so that one is read as empty without asking.
func (f *FreeBSD) readAnchor() (pfAnchorState, error) {
	a := pfAnchorState{redirects: map[redirect]bool{}}
	anchors, err := f.run(nil, pfctlCmd, "-sA")
	if err != nil || !slices.Contains(strings.Fields(string(anchors)), pfAnchor) {
		return a, err
	}
	rules, err := f.run(nil, pfctlCmd, "-a", pfAnchor, "-sr")
	if err != nil {
		return a, err
	}
	for l := range strings.Lines(string(rules)) {
		if strings.TrimSpace(l) == "" {
			continue
		}
		a.signatures = append(a.signatures, ruleSignature(l))
		if b, ok := parseDHCPBlock(ruleLabel(l)); ok {
			a.rules.DHCP = append(a.rules.DHCP, b)
		}
	}
	slices.Sort(a.signatures)
	a.rules.DHCP = normaliseDHCPBlocks(a.rules.DHCP)

	nat, err := f.run(nil, pfctlCmd, "-a", pfAnchor, "-sn")
	if err != nil {
		return a, err
	}
	for l := range strings.Lines(string(nat)) {
		if r, ok := parseRedirect(l); ok {
			a.redirects[r] = true
		}
	}
	return a, nil
}

func ruleLabel(l string) string {
	_, label, _ := strings.Cut(l, ` label "`)
	label, _, _ = strings.Cut(label, `"`)
	return label
}

// ruleSignature is the part of a filter rule that pfctl prints as it was written: action, direction, interface, address
// family and label. It prints ports by service name and adds defaults, so the rest cannot be compared.
func ruleSignature(l string) string {
	head, _, _ := strings.Cut(l, " from ")
	head, _, _ = strings.Cut(head, " all ")
	return head + " " + ruleLabel(l)
}

// parseRedirect reads "rdr pass on wg0 inet proto udp from 10.0.0.5 to 10.0.0.1 port = vxlan -> 10.0.0.1 port 40000".
func parseRedirect(l string) (redirect, bool) {
	w := strings.Fields(l)
	from, to := slices.Index(w, "from"), slices.Index(w, "->")
	if len(w) == 0 || w[0] != "rdr" || from < 0 || to < 0 || from+1 >= len(w) || to+3 >= len(w) || w[to+2] != "port" {
		return redirect{}, false
	}
	src, err := netip.ParseAddr(w[from+1])
	dst, derr := netip.ParseAddr(w[to+1])
	p, perr := strconv.ParseUint(w[to+3], 10, 16)
	return redirect{src, netip.AddrPortFrom(dst, uint16(p))}, err == nil && derr == nil && perr == nil
}

// filterRules: a redirected packet skips these, so the two blocks see only traffic that is not from a tunnel's own peer.
// Outgoing VXLAN makes no state, as a peer's forged reply would match it and skip them too.
func filterRules(r BridgeRules) []string {
	var rules []string
	add := func(label, format string, args ...any) {
		rules = append(rules, fmt.Sprintf(format, args...)+` label "`+label+`"`)
	}
	add("lanroam tunnel", "block drop in quick inet proto udp from any to (%s) port %d", Interface, vxlan.Port)
	add("lanroam local", "block drop in quick inet proto udp from any to (%s) port %d:%d", Interface, localPortBase, localPortLimit-1)
	for _, d := range r.DHCP {
		dir := "in"
		if d.Dir == DHCPToPort {
			dir = "out"
		}
		label := fmt.Sprintf("lanroam %s %d", d.Dir, d.VNI)
		add(label, "block drop %s quick on %s inet proto udp from any port 67 to any", dir, PortName(d.VNI))
		add(label, "block drop %s quick on %s inet6 proto udp from any port 547 to any", dir, PortName(d.VNI))
	}
	add("lanroam ports", "pass quick on %s all no state", passRuleGroup)
	add("lanroam sent", "pass out quick on %s inet proto udp from (%s) to any port %d no state", Interface, Interface, vxlan.Port)
	add("lanroam vxlan", "pass in quick on %s inet proto udp from any to any port %d", Interface, vxlan.Port)
	return rules
}

// pfRules is the whole anchor: pfctl -f replaces its rdr and filter rules in one transaction.
func pfRules(r BridgeRules, redirects map[redirect]bool) string {
	var b strings.Builder
	for _, x := range slices.SortedFunc(maps.Keys(redirects), compareRedirects) {
		fmt.Fprintf(&b, "rdr pass on %s inet proto udp from %s to %s port %d -> %s port %d\n",
			Interface, x.from, x.to.Addr(), vxlan.Port, x.to.Addr(), x.to.Port())
	}
	for _, l := range filterRules(r) {
		b.WriteString(l + "\n")
	}
	return b.String()
}

func (f *FreeBSD) loadRules(r BridgeRules) error {
	return f.updateAnchor(func(BridgeRules) BridgeRules { return r })
}

func (f *FreeBSD) reloadRules() error {
	return f.updateAnchor(func(loaded BridgeRules) BridgeRules { return loaded })
}

func (f *FreeBSD) updateAnchor(rules func(loaded BridgeRules) BridgeRules) error {
	ifs, err := f.ifconfigAll()
	if err != nil {
		return err
	}
	old, err := f.readAnchor()
	if err != nil {
		return err
	}
	redirects := redirectsFor(ifs)
	if _, err = f.run([]byte(pfRules(rules(old.rules), redirects)), pfctlCmd, "-a", pfAnchor, "-f", "-"); err != nil {
		return err
	}
	// pf matches a state before any rule, and a tunnel's beacons keep one made under the old rules alive for ever.
	rebuilt := slices.ContainsFunc(filterRules(BridgeRules{}), func(l string) bool {
		return !slices.Contains(old.signatures, ruleSignature(l))
	})
	for _, x := range slices.SortedFunc(maps.Keys(redirects), compareRedirects) {
		if old.redirects[x] && !rebuilt {
			continue
		}
		for _, way := range [][2]netip.Addr{{x.from, x.to.Addr()}, {x.to.Addr(), x.from}} {
			if _, err := f.run(nil, pfctlCmd, "-k", way[0].String(), "-k", way[1].String()); err != nil {
				return err
			}
		}
	}
	return nil
}
