package bridge

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Runner runs a command with stdin and returns its stdout. Secrets only ever travel on stdin.
type Runner func(stdin []byte, name string, args ...string) ([]byte, error)

// ExecRunner runs real commands; a failure carries the command's stderr, never its stdin.
func ExecRunner(stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

const (
	ifconfigCmd = "/sbin/ifconfig"
	pfctlCmd    = "/sbin/pfctl"
	wgCmd       = "/usr/local/bin/wg"

	// pfAnchor holds both the rdr and the filter rules; OPNsense's ruleset reaches it through the plugin.
	pfAnchor = "lanroam"
	// portGroup is the interface group of every owned VXLAN port, so one pass rule covers bridged traffic on them.
	portGroup = "lanroam"
	// FreeBSD's vxlan has no head-end replication and one VNI per socket, so each Device gets its own port on a
	// local UDP port of its own, and pf redirects the Device's VXLAN traffic to it.
	devicePortPrefix = "lrd"
	devicePortBase   = 47900
	maxDevicePorts   = 4096
)

// pausedPorts are tunnel ports the loop guard took down on purpose. The FreeBSD Kernel reports them up, so the
// reconciler does not undo a pause; process-wide because the guard and the Kernel are built apart.
var pausedPorts sync.Map

// FreeBSD drives if_wg, if_vxlan, if_bridge and pf through their command-line tools.
type FreeBSD struct {
	run        Runner
	hostBridge string
	// shared holds the shared VXLAN device's settings: on FreeBSD it is the set of Device ports, which may be empty.
	shared VXLANState
}

func NewFreeBSD(hostBridge string, run Runner) *FreeBSD {
	return &FreeBSD{run: run, hostBridge: hostBridge}
}

func (*FreeBSD) Close() error { return nil }

type ifInfo struct {
	up      bool
	mtu     int
	groups  []string
	addrs   []netip.Prefix
	vxlan   *vxlanInfo
	members []string
}

type vxlanInfo struct {
	vni           int
	local, remote netip.AddrPort
}

// parseIfconfig reads `ifconfig -a`, in the formats of sbin/ifconfig (af_inet.c, af_inet6.c, ifvxlan.c, ifbridge.c).
func parseIfconfig(out []byte) (map[string]*ifInfo, error) {
	ifs := map[string]*ifInfo{}
	var cur *ifInfo
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		if line[0] != '\t' && line[0] != ' ' {
			name, rest, ok := strings.Cut(line, ": ")
			if !ok {
				return nil, fmt.Errorf("ifconfig: unexpected line %q", line)
			}
			cur = &ifInfo{}
			ifs[name] = cur
			if _, flags, ok := strings.Cut(rest, "<"); ok {
				flags, _, _ = strings.Cut(flags, ">")
				cur.up = slices.Contains(strings.Split(flags, ","), "UP")
			}
			if _, m, ok := strings.Cut(rest, " mtu "); ok {
				cur.mtu, _ = strconv.Atoi(strings.Fields(m)[0])
			}
			continue
		}
		if cur == nil {
			continue
		}
		f := strings.Fields(line)
		switch f[0] {
		case "inet":
			if p, ok := parseInet(f); ok {
				cur.addrs = append(cur.addrs, p)
			}
		case "inet6":
			if p, ok := parseInet6(f); ok {
				cur.addrs = append(cur.addrs, p)
			}
		case "groups:":
			cur.groups = f[1:]
		case "member:":
			if len(f) > 1 {
				cur.members = append(cur.members, f[1])
			}
		case "vxlan":
			v, err := parseVXLANLine(f)
			if err != nil {
				return nil, err
			}
			cur.vxlan = &v
		}
	}
	return ifs, sc.Err()
}

// parseInet reads "inet 10.0.0.1 netmask 0xffffff00 ...".
func parseInet(f []string) (netip.Prefix, bool) {
	if len(f) < 4 || f[2] != "netmask" {
		return netip.Prefix{}, false
	}
	a, err := netip.ParseAddr(f[1])
	mask, herr := hex.DecodeString(strings.TrimPrefix(f[3], "0x"))
	if err != nil || herr != nil || len(mask) != 4 {
		return netip.Prefix{}, false
	}
	bits := 0
	for _, b := range mask {
		for ; b&0x80 != 0; b <<= 1 {
			bits++
		}
	}
	return netip.PrefixFrom(a, bits), true
}

// parseInet6 reads "inet6 fe80::1%bridge0 prefixlen 64 ...".
func parseInet6(f []string) (netip.Prefix, bool) {
	if len(f) < 4 || f[2] != "prefixlen" {
		return netip.Prefix{}, false
	}
	a, err := netip.ParseAddr(f[1])
	bits, berr := strconv.Atoi(f[3])
	if err != nil || berr != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a.WithZone(""), bits), true
}

// parseVXLANLine reads "vxlan vni 11 local 10.0.0.1:4789 remote 10.0.0.7:4789".
func parseVXLANLine(f []string) (vxlanInfo, error) {
	var v vxlanInfo
	var err error
	if len(f) < 7 || f[1] != "vni" || f[3] != "local" {
		return v, fmt.Errorf("ifconfig: unexpected vxlan line %q", strings.Join(f, " "))
	}
	if v.vni, err = strconv.Atoi(f[2]); err != nil {
		return v, err
	}
	if v.local, err = netip.ParseAddrPort(f[4]); err != nil {
		return v, err
	}
	if v.remote, err = netip.ParseAddrPort(f[6]); err != nil {
		return v, err
	}
	return v, nil
}

func (i *ifInfo) inGroup(g string) bool { return i != nil && slices.Contains(i.groups, g) }

func (i *ifInfo) inet4() []netip.Prefix {
	var out []netip.Prefix
	for _, a := range i.addrs {
		if a.Addr().Is4() {
			out = append(out, a)
		}
	}
	return out
}

type devicePort struct {
	name      string
	localPort uint16
	info      *ifInfo
	master    string
}

func memberOf(ifs map[string]*ifInfo) map[string]string {
	m := map[string]string{}
	for name, i := range ifs {
		for _, mem := range i.members {
			m[mem] = name
		}
	}
	return m
}

func devicePorts(ifs map[string]*ifInfo) []devicePort {
	masters := memberOf(ifs)
	var out []devicePort
	for name, i := range ifs {
		if !strings.HasPrefix(name, devicePortPrefix) || i.vxlan == nil {
			continue
		}
		out = append(out, devicePort{name, i.vxlan.local.Port(), i, masters[name]})
	}
	slices.SortFunc(out, func(a, b devicePort) int { return strings.Compare(a.name, b.name) })
	return out
}

func (f *FreeBSD) ifconfigAll() (map[string]*ifInfo, error) {
	out, err := f.run(nil, ifconfigCmd, "-a")
	if err != nil {
		return nil, err
	}
	return parseIfconfig(out)
}

func (f *FreeBSD) Current() (Current, error) {
	ifs, err := f.ifconfigAll()
	if err != nil {
		return Current{}, err
	}
	var c Current
	if hb := ifs[f.hostBridge]; hb != nil {
		c.HostBridge = hb.inGroup("bridge")
		c.LAN = hb.addrs
	}
	if c.Rules, err = f.readRules(); err != nil {
		return Current{}, err
	}
	rdr, err := f.readRedirects()
	if err != nil {
		return Current{}, err
	}
	c.VXLAN = f.sharedState(devicePorts(ifs), rdr)
	c.Ports = remotePorts(ifs)
	wg := ifs[Interface]
	if wg == nil {
		return c, nil
	}
	if !wg.inGroup("wg") {
		return Current{}, fmt.Errorf("%s exists but is not a WireGuard device, refusing to touch it", Interface)
	}
	c.Exists, c.Up, c.MTU = true, wg.up, wg.mtu
	if a := wg.inet4(); len(a) == 1 {
		c.Address = a[0]
	}
	dump, err := f.run(nil, wgCmd, "show", Interface, "dump")
	if err != nil {
		return Current{}, err
	}
	if err := parseWGDump(dump, &c); err != nil {
		return Current{}, err
	}
	return c, nil
}

func remotePorts(ifs map[string]*ifInfo) map[int]Port {
	masters := memberOf(ifs)
	ports := map[int]Port{}
	for name, i := range ifs {
		if !strings.HasPrefix(name, ownedPortPrefix) || i.vxlan == nil {
			continue
		}
		_, paused := pausedPorts.Load(name)
		ports[i.vxlan.vni] = Port{
			VNI: i.vxlan.vni, DstPort: int(i.vxlan.remote.Port()), Local: i.vxlan.local.Addr(), Remote: i.vxlan.remote.Addr(),
			Master: masters[name], MTU: i.mtu, Up: i.up || paused,
			// FreeBSD's vxlan sends without Don't Fragment, so there is no PMTU check for the route cap to get under.
			RouteMTU: PMTUCheckBypassMTU,
		}
	}
	return ports
}

// sharedState reports the Device ports as the shared VXLAN device; a port only counts as an FDB entry once all of
// it, pf redirect included, matches.
func (f *FreeBSD) sharedState(ports []devicePort, rdr map[netip.Addr]uint16) VXLANState {
	v := f.shared
	if !v.Exists && len(ports) > 0 {
		p := ports[0]
		v = VXLANState{Exists: true, VNI: VNI, Port: VXLANPort, Local: p.info.vxlan.local.Addr(), MTU: p.info.mtu,
			Master: p.master, Up: p.info.up}
	}
	v.Hairpin = v.Exists
	v.FDB = map[netip.Addr]bool{}
	for _, p := range ports {
		x := p.info.vxlan
		if x.vni == VNI && x.remote.Port() == VXLANPort && x.local.Addr() == v.Local && p.info.mtu == v.MTU &&
			p.master == v.Master && p.info.up && rdr[x.remote.Addr()] == p.localPort {
			v.FDB[x.remote.Addr()] = true
		}
	}
	return v
}

// parseWGDump reads `wg show wg0 dump`: the device line, then one tab-separated line per peer.
func parseWGDump(out []byte, c *Current) error {
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	dev := strings.Split(lines[0], "\t")
	if len(dev) < 3 {
		return fmt.Errorf("wg dump: unexpected device line")
	}
	if dev[0] != "(none)" {
		k, err := wgtypes.ParseKey(dev[1])
		if err != nil {
			return fmt.Errorf("wg dump: public key: %w", err)
		}
		c.PublicKey = k
	}
	c.ListenPort, _ = strconv.Atoi(dev[2])
	c.Peers = map[wgtypes.Key]PeerState{}
	for _, l := range lines[1:] {
		p := strings.Split(l, "\t")
		if len(p) != 8 {
			return fmt.Errorf("wg dump: unexpected peer line with %d fields", len(p))
		}
		key, err := wgtypes.ParseKey(p[0])
		if err != nil {
			return fmt.Errorf("wg dump: peer key: %w", err)
		}
		var ps PeerState
		if p[1] != "(none)" {
			if ps.PSK, err = wgtypes.ParseKey(p[1]); err != nil {
				return fmt.Errorf("wg dump: psk: %w", err)
			}
		}
		if ap, err := netip.ParseAddrPort(p[2]); err == nil {
			ps.Endpoint = ap.Addr().Unmap()
		}
		if a, err := netip.ParsePrefix(p[3]); err == nil && a.Addr().Is4() && a.Bits() == 32 {
			ps.Address = a.Addr()
		}
		if hs, _ := strconv.ParseInt(p[4], 10, 64); hs > 0 {
			ps.LastHandshake = time.Unix(hs, 0)
		}
		ps.Rx, _ = strconv.ParseUint(p[5], 10, 64)
		ps.Tx, _ = strconv.ParseUint(p[6], 10, 64)
		ps.Keepalive, _ = strconv.Atoi(p[7])
		c.Peers[key] = ps
	}
	return nil
}

// pfctl fails on an anchor that was never loaded; that is an empty anchor.
func (f *FreeBSD) pfShow(what string) ([]byte, error) {
	out, err := f.run(nil, pfctlCmd, "-a", pfAnchor, what)
	if err != nil && (strings.Contains(err.Error(), "Invalid argument") || strings.Contains(err.Error(), "does not exist")) {
		return nil, nil
	}
	return out, err
}

const (
	pfPortsLabel = "lanroam ports"
	// FreeBSD's bridge can only drop non-IP frames with pf ether rules, which OPNsense's ruleset has no anchor
	// for. The request is recorded on the ports rule so the reconciler converges; the loop guard still pauses.
	pfPortsBeaconLabel = "lanroam beacon"
)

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
		if label == pfPortsBeaconLabel {
			r.DropLANBeacons = true
		} else if b, ok := parseDHCPBlock(label); ok {
			r.DHCP = append(r.DHCP, b)
		}
	}
	r.DHCP = normaliseDHCPBlocks(r.DHCP)
	return r, nil
}

// readRedirects reads "rdr pass on wg0 inet proto udp from 10.0.0.5 to 10.0.0.1 port = 4789 -> 10.0.0.1 port 47900".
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
			Interface, x.remote.Addr(), x.local.Addr(), VXLANPort, x.local.Addr(), d.localPort)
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
	label := pfPortsLabel
	if r.DropLANBeacons {
		label = pfPortsBeaconLabel
	}
	fmt.Fprintf(&b, "pass quick on %s all no state label \"%s\"\n", portGroup, label)
	fmt.Fprintf(&b, "pass in quick on %s inet proto udp to port %d label \"lanroam vxlan\"\n", Interface, VXLANPort)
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

func (f *FreeBSD) ifconfig(args ...string) error {
	_, err := f.run(nil, ifconfigCmd, args...)
	return err
}

// createVXLAN clones a vxlan device and renames it, destroying the clone if the rename fails so none is left unowned.
func (f *FreeBSD) createVXLAN(name string, vni int, local, remote netip.AddrPort, mtu int, master string) error {
	out, err := f.run(nil, ifconfigCmd, "vxlan", "create", "vxlanid", strconv.Itoa(vni),
		"vxlanlocal", local.Addr().String(), "vxlanremote", remote.Addr().String(),
		"vxlanlocalport", strconv.Itoa(int(local.Port())), "vxlanremoteport", strconv.Itoa(int(remote.Port())), "-vxlanlearn")
	if err != nil {
		return err
	}
	clone := strings.TrimSpace(string(out))
	if err := f.ifconfig(clone, "name", name); err != nil {
		_ = f.ifconfig(clone, "destroy")
		return err
	}
	if err := f.ifconfig(name, "mtu", strconv.Itoa(mtu), "group", portGroup); err != nil {
		return err
	}
	if err := f.ifconfig(master, "addm", name); err != nil {
		return err
	}
	return f.ifconfig(name, "up")
}

func (f *FreeBSD) destroy(name string) error {
	pausedPorts.Delete(name)
	err := f.ifconfig(name, "destroy")
	if err != nil && strings.Contains(err.Error(), "does not exist") {
		return nil
	}
	return err
}

func (f *FreeBSD) applyShared(a Action) (bool, error) {
	switch a := a.(type) {
	case CreateVXLAN:
		f.shared = VXLANState{Exists: true, VNI: VNI, Port: VXLANPort, Local: a.Local, MTU: a.MTU}
		return true, nil
	case VXLANHairpin:
		// The host bridge forwards between Device ports like any others.
		return true, nil
	case DeleteVXLAN, SetVXLANMTU, EnslaveVXLAN, VXLANUp, AddFDB, DelFDB:
	default:
		return false, nil
	}
	ifs, err := f.ifconfigAll()
	if err != nil {
		return true, err
	}
	ports := devicePorts(ifs)
	if !f.shared.Exists && len(ports) > 0 {
		f.shared = f.sharedState(ports, nil)
	}
	each := func(args ...string) error {
		for _, p := range ports {
			if err := f.ifconfig(append([]string{p.name}, args...)...); err != nil {
				return err
			}
		}
		return nil
	}
	switch a := a.(type) {
	case DeleteVXLAN:
		for _, p := range ports {
			if err := f.destroy(p.name); err != nil {
				return true, err
			}
		}
		f.shared = VXLANState{}
		return true, f.reloadRules()
	case SetVXLANMTU:
		f.shared.MTU = a.MTU
		return true, each("mtu", strconv.Itoa(a.MTU))
	case EnslaveVXLAN:
		f.shared.Master = a.Master
		for _, p := range ports {
			if p.master != a.Master {
				if err := f.ifconfig(a.Master, "addm", p.name); err != nil {
					return true, err
				}
			}
		}
		return true, nil
	case VXLANUp:
		f.shared.Up = true
		return true, each("up")
	case DelFDB:
		return true, f.delDevice(ports, a.Dst)
	case AddFDB:
		return true, f.addDevice(ports, a.Dst)
	}
	return true, nil
}

func (f *FreeBSD) delDevice(ports []devicePort, dst netip.Addr) error {
	for _, p := range ports {
		if p.info.vxlan.remote.Addr() == dst {
			if err := f.destroy(p.name); err != nil {
				return err
			}
		}
	}
	return f.reloadRules()
}

// addDevice replaces any port the Device already has, since AddFDB only comes when it does not match.
func (f *FreeBSD) addDevice(ports []devicePort, dst netip.Addr) error {
	used := map[uint16]bool{}
	for _, p := range ports {
		if p.info.vxlan.remote.Addr() == dst {
			if err := f.destroy(p.name); err != nil {
				return err
			}
			continue
		}
		used[p.localPort] = true
	}
	n := 0
	for ; n < maxDevicePorts && used[uint16(devicePortBase+n)]; n++ {
	}
	if n == maxDevicePorts {
		return fmt.Errorf("no free Device port: %d in use", maxDevicePorts)
	}
	s := f.shared
	err := f.createVXLAN(fmt.Sprintf("%s%d", devicePortPrefix, n), VNI, netip.AddrPortFrom(s.Local, uint16(devicePortBase+n)),
		netip.AddrPortFrom(dst, VXLANPort), s.MTU, s.Master)
	if err != nil {
		return err
	}
	return f.reloadRules()
}

func (f *FreeBSD) Apply(a Action) error {
	if ok, err := f.applyShared(a); ok {
		return err
	}
	switch a := a.(type) {
	case CreatePort:
		p := a.Port
		return f.createVXLAN(PortName(p.VNI), p.VNI, netip.AddrPortFrom(p.Local, VXLANPort), netip.AddrPortFrom(p.Remote, uint16(p.DstPort)), p.MTU, p.Master)
	case DeletePort:
		return f.destroy(PortName(a.Port.VNI))
	case SetBridgeRules:
		return f.loadRules(a.Rules)
	case CreateLink:
		return f.ifconfig(Interface, "create")
	case SetMTU:
		return f.ifconfig(Interface, "mtu", strconv.Itoa(a.MTU))
	case SetAddress:
		return f.setAddress(a.Address)
	case ConfigureDevice:
		_, err := f.run([]byte(a.PrivateKey.String()), wgCmd, "set", Interface, "private-key", "/dev/stdin", "listen-port", strconv.Itoa(a.ListenPort))
		return err
	case SetPeer:
		args := []string{"set", Interface, "peer", a.Key.String(), "preshared-key", "/dev/stdin",
			"allowed-ips", netip.PrefixFrom(a.Address, 32).String(), "persistent-keepalive", strconv.Itoa(a.Keepalive)}
		if a.Endpoint.IsValid() {
			args = append(args, "endpoint", a.Endpoint.String())
		}
		_, err := f.run([]byte(a.PSK.String()), wgCmd, args...)
		return err
	case RemovePeer:
		_, err := f.run(nil, wgCmd, "set", Interface, "peer", a.Key.String(), "remove")
		return err
	case LinkUp:
		return f.ifconfig(Interface, "up")
	}
	return fmt.Errorf("unknown action %T", a)
}

func (f *FreeBSD) setAddress(want netip.Prefix) error {
	ifs, err := f.ifconfigAll()
	if err != nil {
		return err
	}
	wg := ifs[Interface]
	if wg == nil {
		return errors.New(Interface + " does not exist")
	}
	for _, a := range wg.inet4() {
		if err := f.ifconfig(Interface, "inet", a.Addr().String(), "-alias"); err != nil {
			return err
		}
	}
	return f.ifconfig(Interface, "inet", want.String(), "alias")
}
