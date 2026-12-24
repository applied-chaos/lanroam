package bridge

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

const pfPortsLabel = "lanroam ports"

// pfctl fails on an anchor that was never loaded, so that one is read as empty without asking.
func (f *FreeBSD) pfShow(what string) ([]byte, error) {
	anchors, err := f.run(nil, pfctlCmd, "-sA")
	if err != nil {
		return nil, err
	}
	if !slices.Contains(strings.Fields(string(anchors)), pfAnchor) {
		return nil, nil
	}
	return f.run(nil, pfctlCmd, "-a", pfAnchor, what)
}

func (f *FreeBSD) readRules() (BridgeRules, error) {
	out, err := f.pfShow("-sr")
	if err != nil {
		return BridgeRules{}, err
	}
	var r BridgeRules
	for _, l := range strings.Split(string(out), "\n") {
		_, label, ok := strings.Cut(l, ` label "`)
		if !ok {
			continue
		}
		label, _, _ = strings.Cut(label, `"`)
		if b, ok := parseDHCPBlock(label); ok {
			r.DHCP = append(r.DHCP, b)
		}
	}
	r.DHCP = normaliseDHCPBlocks(r.DHCP)
	return r, nil
}

// readRedirects reads "rdr pass on wg0 inet proto udp from 10.0.0.5 to 10.0.0.1 port = 4789 -> 10.0.0.1 port 40000".
func (f *FreeBSD) readRedirects() (map[netip.Addr]uint16, error) {
	out, err := f.pfShow("-sn")
	if err != nil {
		return nil, err
	}
	rdr := map[netip.Addr]uint16{}
	for _, l := range strings.Split(string(out), "\n") {
		w := strings.Fields(l)
		from, to := slices.Index(w, "from"), slices.Index(w, "->")
		if len(w) == 0 || w[0] != "rdr" || from < 0 || to < 0 || from+1 >= len(w) || to+3 >= len(w) || w[to+2] != "port" {
			continue
		}
		a, err := netip.ParseAddr(w[from+1])
		p, perr := strconv.ParseUint(w[to+3], 10, 16)
		if err == nil && perr == nil {
			rdr[a] = uint16(p)
		}
	}
	return rdr, nil
}

// pfRules is the whole anchor: pfctl -f replaces its rdr and filter rules in one transaction.
func pfRules(r BridgeRules, devs []devicePort) string {
	var b strings.Builder
	for _, d := range devs {
		x := d.info.vxlan
		fmt.Fprintf(&b, "rdr pass on %s inet proto udp from %s to %s port %d -> %s port %d\n",
			Interface, x.remote.Addr(), x.local.Addr(), vxlan.Port, x.local.Addr(), d.localPort)
	}
	for _, d := range r.DHCP {
		dir := "in"
		if d.Dir == DHCPToPort {
			dir = "out"
		}
		for _, fam := range []struct {
			af   string
			port int
		}{{"inet", 67}, {"inet6", 547}} {
			fmt.Fprintf(&b, "block drop %s quick on %s %s proto udp from any port %d label \"lanroam %s %d\"\n",
				dir, PortName(d.VNI), fam.af, fam.port, d.Dir, d.VNI)
		}
	}
	fmt.Fprintf(&b, "pass quick on %s all no state label \"%s\"\n", passRuleGroup, pfPortsLabel)
	fmt.Fprintf(&b, "pass in quick on %s inet proto udp to port %d label \"lanroam vxlan\"\n", Interface, vxlan.Port)
	return b.String()
}

func (f *FreeBSD) loadRules(r BridgeRules) error {
	ifs, err := f.ifconfigAll()
	if err != nil {
		return err
	}
	_, err = f.run([]byte(pfRules(r, devicePorts(ifs))), pfctlCmd, "-a", pfAnchor, "-f", "-")
	return err
}

func (f *FreeBSD) reloadRules() error {
	r, err := f.readRules()
	if err != nil {
		return err
	}
	return f.loadRules(r)
}
