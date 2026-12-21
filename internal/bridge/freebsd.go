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
	sysctlCmd   = "/sbin/sysctl"
	wgCmd       = "/usr/local/bin/wg"

	// pfAnchor holds both the rdr and the filter rules; OPNsense's ruleset reaches it through the plugin.
	pfAnchor        = "lanroam"
	passRuleGroup   = "lanroam"
	loopPausedGroup = "lanroam_paused"
	// FreeBSD's vxlan has no head-end replication and one VNI per socket, so each Device gets its own port on a
	// local UDP port of its own, and pf redirects the Device's VXLAN traffic to it.
	devicePortPrefix = "lrd"
	devicePortBase   = 40000
	maxDevicePorts   = 4096
)

// FreeBSD drives if_wg, if_vxlan, if_bridge and pf through their command-line tools.
type FreeBSD struct {
	run        Runner
	hostBridge string
	devices    devicePortSettings
}

// devicePortSettings stand in for the shared VXLAN device, which on FreeBSD is only the Device ports.
type devicePortSettings struct {
	exists, up bool
	local      netip.Addr
	master     string
}

func settingsOf(p devicePort) devicePortSettings {
	return devicePortSettings{exists: true, up: p.info.up, local: p.info.vxlan.local.Addr(), master: p.master}
}

func (s devicePortSettings) matches(p devicePort, rdr map[netip.Addr]uint16) bool {
	x := p.info.vxlan
	return x.vni == VNI && x.remote.Port() == VXLANPort && x.local.Addr() == s.local &&
		p.master == s.master && p.info.up && rdr[x.remote.Addr()] == p.localPort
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
				if mf := strings.Fields(m); len(mf) > 0 {
					cur.mtu, _ = strconv.Atoi(mf[0])
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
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

// checkBridgeFilter needs pf to see bridged IP on member ports, for the DHCP blocks, and to pass every other
// EtherType, which pfil_onlyip=1 would drop: beacons and inline-tagged frames among them.
func (f *FreeBSD) checkBridgeFilter() error {
	out, err := f.run(nil, sysctlCmd, "-n", "net.link.bridge.pfil_member", "net.link.bridge.pfil_onlyip")
	if err != nil {
		return err
	}
	if got := strings.Fields(string(out)); !slices.Equal(got, []string{"1", "0"}) {
		return fmt.Errorf("set net.link.bridge.pfil_member=1 and net.link.bridge.pfil_onlyip=0 (now %v)", got)
	}
	return nil
}

func (f *FreeBSD) Current() (Current, error) {
	if err := f.checkBridgeFilter(); err != nil {
		return Current{}, err
	}
	ifs, err := f.ifconfigAll()
	if err != nil {
		return Current{}, err
	}
	// FreeBSD's bridge drops non-IP frames only with pf ether rules, which OPNsense's ruleset cannot anchor.
	c := Current{NoBeaconDrop: true}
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
	if c.VXLAN.Exists {
		// if_bridge gives every member the host bridge's MTU and refuses to change it. vxlan sends without Don't
		// Fragment, so larger frames fragment inside WireGuard; the planned MTU is reported, derived as planned.
		c.VXLAN.MTU = wg.mtu - vxlanOverhead
	}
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
		paused := i.inGroup(loopPausedGroup)
		ports[i.vxlan.vni] = Port{
			VNI: i.vxlan.vni, DstPort: int(i.vxlan.remote.Port()), Local: i.vxlan.local.Addr(), Remote: i.vxlan.remote.Addr(),
			Master: masters[name], MTU: RemoteMTU, Up: i.up || paused,
			// The MTU is the host bridge's (see Current), and FreeBSD's vxlan sends without Don't Fragment, so
			// there is no PMTU check for the route cap to get under.
			RouteMTU: PMTUCheckBypassMTU,
		}
	}
	return ports
}

func (f *FreeBSD) sharedState(ports []devicePort, rdr map[netip.Addr]uint16) VXLANState {
	s := f.devices
	if !s.exists && len(ports) > 0 {
		s = settingsOf(ports[0])
	}
	v := VXLANState{FDB: map[netip.Addr]bool{}}
	if s.exists {
		v = VXLANState{Exists: true, Up: s.up, VNI: VNI, Port: VXLANPort, Local: s.local, Master: s.master,
			Hairpin: true, FDB: v.FDB}
	}
	for _, p := range ports {
		if s.matches(p, rdr) {
			v.FDB[p.info.vxlan.remote.Addr()] = true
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

const pfPortsLabel = "lanroam ports"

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
	fmt.Fprintf(&b, "pass quick on %s all no state label \"%s\"\n", passRuleGroup, pfPortsLabel)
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

func (f *FreeBSD) createVXLAN(name string, vni int, local, remote netip.AddrPort, master string) error {
	out, err := f.run(nil, ifconfigCmd, "vxlan", "create", "vxlanid", strconv.Itoa(vni),
		"vxlanlocal", local.Addr().String(), "vxlanremote", remote.Addr().String(),
		"vxlanlocalport", strconv.Itoa(int(local.Port())), "vxlanremoteport", strconv.Itoa(int(remote.Port())), "-vxlanlearn")
	if err != nil {
		return err
	}
	built := strings.TrimSpace(string(out))
	for _, step := range [][]string{
		{built, "name", name},
		{name, "group", passRuleGroup},
		{master, "addm", name},
		{name, "up"},
	} {
		if err := f.ifconfig(step...); err != nil {
			// an unowned or half-built port would never be planned away
			_ = f.ifconfig(built, "destroy")
			return err
		}
		if step[1] == "name" {
			built = name
		}
	}
	return nil
}

func (f *FreeBSD) destroy(name string) error {
	ifs, err := f.ifconfigAll()
	if err != nil || ifs[name] == nil {
		return err
	}
	return f.ifconfig(name, "destroy")
}

func (f *FreeBSD) applyShared(a Action) (bool, error) {
	switch a := a.(type) {
	case CreateVXLAN:
		f.devices = devicePortSettings{exists: true, local: a.Local}
		return true, nil
	case VXLANHairpin:
		// The host bridge forwards between Device ports like any others.
		return true, nil
	case SetVXLANMTU:
		// The host bridge sets its members' MTU (see Current).
		return true, nil
	case DeleteVXLAN, EnslaveVXLAN, VXLANUp, AddFDB, DelFDB:
	default:
		return false, nil
	}
	ifs, err := f.ifconfigAll()
	if err != nil {
		return true, err
	}
	ports := devicePorts(ifs)
	if !f.devices.exists && len(ports) > 0 {
		f.devices = settingsOf(ports[0])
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
		f.devices = devicePortSettings{}
		return true, f.reloadRules()
	case EnslaveVXLAN:
		f.devices.master = a.Master
		for _, p := range ports {
			if p.master != a.Master {
				if err := f.ifconfig(a.Master, "addm", p.name); err != nil {
					return true, err
				}
			}
		}
		return true, nil
	case VXLANUp:
		f.devices.up = true
		return true, each("up")
	case DelFDB:
		return true, f.delDevice(ports, a.Dst)
	case AddFDB:
		return true, f.replaceDevicePort(ports, a.Dst)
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

func (f *FreeBSD) replaceDevicePort(ports []devicePort, dst netip.Addr) error {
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
	s := f.devices
	err := f.createVXLAN(fmt.Sprintf("%s%d", devicePortPrefix, n), VNI, netip.AddrPortFrom(s.local, uint16(devicePortBase+n)),
		netip.AddrPortFrom(dst, VXLANPort), s.master)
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
		return f.createVXLAN(PortName(p.VNI), p.VNI, netip.AddrPortFrom(p.Local, VXLANPort), netip.AddrPortFrom(p.Remote, uint16(p.DstPort)), p.Master)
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
