package bridge_test

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
)

type bsdHost struct {
	t      *testing.T
	ifs    map[string]*bsdIf
	wg     bsdWG
	pf     *string
	pfil   [2]string
	pfErr  error
	failOn string
	clones int
	calls  [][]string
}

type bsdIf struct {
	up            bool
	mtu           int
	groups        []string
	inet          []netip.Prefix
	inet6         []string
	vni           int
	local, remote netip.AddrPort
	members       []string
}

type bsdWG struct {
	priv  wgtypes.Key
	port  int
	peers map[wgtypes.Key]*bsdPeer
}

type bsdPeer struct {
	psk      wgtypes.Key
	endpoint string
	allowed  string
	ka       int
}

func newBSDHost(t *testing.T, hostBridge string) *bsdHost {
	h := &bsdHost{t: t, pfil: [2]string{"1", "0"}, ifs: map[string]*bsdIf{
		"igb1":     {up: true, mtu: 1500, groups: []string{"lan"}},
		hostBridge: {up: true, mtu: 1500, groups: []string{"bridge"}, members: []string{"igb1"}, inet: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}, inet6: []string{"fe80::1%" + hostBridge}},
	}}
	return h
}

func (h *bsdHost) kernel(hostBridge string) *bridge.FreeBSD {
	return bridge.NewFreeBSD(hostBridge, h.run)
}

func (h *bsdHost) run(stdin []byte, name string, args ...string) ([]byte, error) {
	h.calls = append(h.calls, append([]string{name}, args...))
	switch name {
	case "/sbin/ifconfig":
		return h.ifconfig(args)
	case "/usr/local/bin/wg":
		return h.wgCmd(stdin, args)
	case "/sbin/pfctl":
		return h.pfctl(stdin, args)
	case "/sbin/sysctl":
		if slices.Equal(args, []string{"-n", "net.link.bridge.pfil_member", "net.link.bridge.pfil_onlyip"}) {
			return []byte(h.pfil[0] + "\n" + h.pfil[1] + "\n"), nil
		}
	}
	return nil, fmt.Errorf("unexpected command %s", name)
}

func (h *bsdHost) ifconfig(a []string) ([]byte, error) {
	if h.failOn != "" && slices.Contains(a, h.failOn) {
		return nil, fmt.Errorf("ifconfig: %s failed", h.failOn)
	}
	if len(a) == 1 && a[0] == "-a" {
		return []byte(h.render()), nil
	}
	if a[0] == "vxlan" && a[1] == "create" {
		n := fmt.Sprintf("vxlan%d", h.clones)
		h.clones++
		i := &bsdIf{mtu: 1500, groups: []string{"vxlan"}}
		var lp, rp uint16
		var la, ra netip.Addr
		for k := 2; k < len(a); k++ {
			switch a[k] {
			case "vxlanid":
				k++
				i.vni, _ = strconv.Atoi(a[k])
			case "vxlanlocal":
				k++
				la = netip.MustParseAddr(a[k])
			case "vxlanremote":
				k++
				ra = netip.MustParseAddr(a[k])
			case "vxlanlocalport":
				k++
				p, _ := strconv.Atoi(a[k])
				lp = uint16(p)
			case "vxlanremoteport":
				k++
				p, _ := strconv.Atoi(a[k])
				rp = uint16(p)
			case "-vxlanlearn":
			default:
				return nil, fmt.Errorf("ifconfig: bad vxlan parameter %s", a[k])
			}
		}
		i.local, i.remote = netip.AddrPortFrom(la, lp), netip.AddrPortFrom(ra, rp)
		h.ifs[n] = i
		return []byte(n + "\n"), nil
	}
	if a[0] == "wg0" && len(a) == 2 && a[1] == "create" {
		if h.ifs["wg0"] != nil {
			return nil, errors.New("ifconfig: SIOCIFCREATE2 (wg0): File exists")
		}
		h.ifs["wg0"] = &bsdIf{mtu: 1420, groups: []string{"wg"}}
		h.wg = bsdWG{peers: map[wgtypes.Key]*bsdPeer{}}
		return nil, nil
	}
	i := h.ifs[a[0]]
	if i == nil {
		return nil, fmt.Errorf("ifconfig: interface %s does not exist", a[0])
	}
	for k := 1; k < len(a); k++ {
		switch a[k] {
		case "up":
			i.up = true
		case "down":
			i.up = false
		case "destroy":
			delete(h.ifs, a[0])
			for _, o := range h.ifs {
				o.members = slices.DeleteFunc(o.members, func(m string) bool { return m == a[0] })
			}
		case "name":
			k++
			h.ifs[a[k]] = i
			delete(h.ifs, a[0])
		case "mtu":
			k++
			// as ifhwioctl: a bridge member's MTU is the bridge's
			if h.bridgeOf(a[0]) != nil {
				return nil, errors.New("ifconfig: ioctl SIOCSIFMTU (set mtu): Operation not supported")
			}
			i.mtu, _ = strconv.Atoi(a[k])
		case "group":
			k++
			i.groups = append(i.groups, a[k])
		case "addm":
			k++
			if h.ifs[a[k]] == nil || slices.Contains(i.members, a[k]) {
				return nil, fmt.Errorf("ifconfig: BRDGADD %s: File exists", a[k])
			}
			// as bridge_ioctl_add: the first member sets the bridge's MTU, later ones take it
			if len(i.members) == 0 {
				i.mtu = h.ifs[a[k]].mtu
			} else {
				h.ifs[a[k]].mtu = i.mtu
			}
			i.members = append(i.members, a[k])
		case "inet":
			p := a[k+1]
			switch a[k+2] {
			case "-alias":
				i.inet = slices.DeleteFunc(i.inet, func(x netip.Prefix) bool { return x.Addr().String() == p })
			case "alias":
				i.inet = append(i.inet, netip.MustParsePrefix(p))
			}
			k += 2
		default:
			return nil, fmt.Errorf("ifconfig: unexpected %v", a)
		}
	}
	return nil, nil
}

func (h *bsdHost) bridgeOf(member string) *bsdIf {
	for _, i := range h.ifs {
		if slices.Contains(i.members, member) {
			return i
		}
	}
	return nil
}

func (h *bsdHost) render() string {
	var b strings.Builder
	names := make([]string, 0, len(h.ifs))
	for n := range h.ifs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		i := h.ifs[n]
		flags := "BROADCAST,RUNNING,SIMPLEX,MULTICAST"
		if i.up {
			flags = "UP," + flags
		}
		fmt.Fprintf(&b, "%s: flags=1008843<%s,LOWER_UP> metric 0 mtu %d\n\toptions=0\n", n, flags, i.mtu)
		for _, p := range i.inet {
			m := ^uint32(0) << (32 - p.Bits())
			fmt.Fprintf(&b, "\tinet %s netmask 0x%08x\n", p.Addr(), m)
		}
		for _, a := range i.inet6 {
			fmt.Fprintf(&b, "\tinet6 %s prefixlen 64 scopeid 0x5\n", a)
		}
		if i.vni != 0 {
			fmt.Fprintf(&b, "\tvxlan vni %d local %s remote %s\n", i.vni, i.local, i.remote)
		}
		fmt.Fprintf(&b, "\tgroups: %s\n", strings.Join(i.groups, " "))
		for _, m := range i.members {
			fmt.Fprintf(&b, "\tmember: %s flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n\t        ifmaxaddr 0 port 7 priority 128 path cost 2000\n", m)
		}
	}
	return b.String()
}

func (h *bsdHost) wgCmd(stdin []byte, a []string) ([]byte, error) {
	if h.ifs["wg0"] == nil {
		return nil, errors.New("Unable to access interface: No such file or directory")
	}
	if slices.Equal(a, []string{"show", "wg0", "dump"}) {
		var b strings.Builder
		if h.wg.priv == (wgtypes.Key{}) {
			fmt.Fprintf(&b, "(none)\t(none)\t%d\toff\n", h.wg.port)
		} else {
			fmt.Fprintf(&b, "%s\t%s\t%d\toff\n", h.wg.priv, h.wg.priv.PublicKey(), h.wg.port)
		}
		for k, p := range h.wg.peers {
			psk, ka := "(none)", "off"
			if p.psk != (wgtypes.Key{}) {
				psk = p.psk.String()
			}
			if p.ka != 0 {
				ka = strconv.Itoa(p.ka)
			}
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t0\t0\t0\t%s\n", k, psk, p.endpoint, p.allowed, ka)
		}
		return []byte(b.String()), nil
	}
	if len(a) < 2 || a[0] != "set" || a[1] != "wg0" {
		return nil, fmt.Errorf("wg: unexpected %v", a)
	}
	key := func() (wgtypes.Key, error) { return wgtypes.ParseKey(strings.TrimSpace(string(stdin))) }
	var peer *bsdPeer
	for k := 2; k < len(a); k++ {
		switch a[k] {
		case "private-key":
			k++
			pk, err := key()
			if err != nil || a[k] != "/dev/stdin" {
				return nil, fmt.Errorf("wg: private key: %v", err)
			}
			h.wg.priv = pk
		case "listen-port":
			k++
			h.wg.port, _ = strconv.Atoi(a[k])
		case "peer":
			k++
			pk, err := wgtypes.ParseKey(a[k])
			if err != nil {
				return nil, err
			}
			if k+1 < len(a) && a[k+1] == "remove" {
				delete(h.wg.peers, pk)
				return nil, nil
			}
			if h.wg.peers[pk] == nil {
				h.wg.peers[pk] = &bsdPeer{endpoint: "(none)", allowed: "(none)"}
			}
			peer = h.wg.peers[pk]
		case "preshared-key":
			k++
			psk, err := key()
			if err != nil || a[k] != "/dev/stdin" {
				return nil, fmt.Errorf("wg: psk: %v", err)
			}
			peer.psk = psk
		case "allowed-ips":
			k++
			peer.allowed = a[k]
		case "persistent-keepalive":
			k++
			peer.ka, _ = strconv.Atoi(a[k])
		case "endpoint":
			k++
			peer.endpoint = a[k]
		default:
			return nil, fmt.Errorf("wg: unexpected %s", a[k])
		}
	}
	return nil, nil
}

func (h *bsdHost) pfctl(stdin []byte, a []string) ([]byte, error) {
	if h.pfErr != nil {
		return nil, h.pfErr
	}
	if slices.Equal(a, []string{"-sA"}) {
		if h.pf == nil {
			return nil, nil
		}
		return []byte("  lanroam\n"), nil
	}
	if len(a) < 3 || a[0] != "-a" || a[1] != "lanroam" {
		return nil, fmt.Errorf("pfctl: unexpected %v", a)
	}
	if a[2] == "-f" {
		s := string(stdin)
		h.pf = &s
		return nil, nil
	}
	if h.pf == nil {
		return nil, errors.New("pfctl: DIOCGETRULES: Invalid argument")
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(*h.pf), "\n") {
		isRdr := strings.HasPrefix(l, "rdr ")
		l = strings.NewReplacer("port 67 ", "port = bootps ", "port 547 ", "port = dhcpv6-server ", "port 4789 ->", "port = 4789 ->").Replace(l)
		if (a[2] == "-sn") == isRdr {
			out = append(out, l)
		}
	}
	return []byte(strings.Join(out, "\n") + "\n"), nil
}

func TestReconcileFreeBSD(t *testing.T) {
	h := newBSDHost(t, "br0")
	reconcileSuite(t, h.kernel("br0"), "br0")
}

func TestRemoteBridgeFreeBSD(t *testing.T) {
	h := newBSDHost(t, "br0")
	remoteSuite(t, h.kernel("br0"), func() bridge.Kernel { return newBSDHost(t, "br0").kernel("br0") })
}

func TestFreeBSDBridgeConvergesAfterARestart(t *testing.T) {
	h := newBSDHost(t, "br0")
	priv, _ := wgtypes.GeneratePrivateKey()
	cfg := bridge.Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}
	d := bridgeWithRemote(t)
	d.Peers[1].Link = bridge.RemoteBridgeLink{VNI: 1001, BlockDHCP: true}
	if _, err := bridge.Reconcile(h.kernel("br0"), cfg, d); err != nil {
		t.Fatal(err)
	}
	acts, err := bridge.Reconcile(h.kernel("br0"), cfg, d)
	if err != nil || len(acts) != 0 {
		t.Fatalf("after a restart: %v %#v", err, acts)
	}
	c, err := h.kernel("br0").Current()
	if err != nil {
		t.Fatal(err)
	}
	if want := []bridge.DHCPBlock{{VNI: 1001, Dir: bridge.DHCPFromPort}}; !slices.Equal(c.Rules.DHCP, want) || c.Rules.DropLANBeacons || !c.NoBeaconDrop {
		t.Fatalf("rules %+v", c.Rules)
	}
	if len(c.LAN) != 2 || c.LAN[0] != netip.MustParsePrefix("192.168.1.1/24") || c.LAN[1] != netip.MustParsePrefix("fe80::1/64") {
		t.Fatalf("lan %v", c.LAN)
	}
	if !strings.Contains(*h.pf, "block drop in quick on lrb1001 inet proto udp from any port 67 label \"lanroam from 1001\"") ||
		!strings.Contains(*h.pf, "rdr pass on wg0 inet proto udp from 100.96.0.2 to 100.96.0.1 port 4789 -> 100.96.0.1 port 40000") {
		t.Fatalf("pf anchor:\n%s", *h.pf)
	}
}

func TestFreeBSDKeepsKeysOffTheCommandLine(t *testing.T) {
	h := newBSDHost(t, "br0")
	priv, _ := wgtypes.GeneratePrivateKey()
	d := loadFixture(t)
	d.Peers[0].PSK = wgtypes.Key{7}
	if _, err := bridge.Reconcile(h.kernel("br0"), bridge.Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}, d); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.calls {
		if l := strings.Join(c, " "); strings.Contains(l, priv.String()) || strings.Contains(l, d.Peers[0].PSK.String()) {
			t.Fatalf("a secret is on the command line: %s", l)
		}
	}
	if h.wg.peers[d.Peers[0].Key].psk != d.Peers[0].PSK {
		t.Fatal("psk did not reach the kernel")
	}
}

func TestFreeBSDRefusesForeignDevice(t *testing.T) {
	h := newBSDHost(t, "br0")
	h.ifs["wg0"] = &bsdIf{mtu: 1500, groups: []string{"tun"}}
	if _, err := h.kernel("br0").Current(); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("err = %v", err)
	}
}

func TestFreeBSDNeedsPfOnBridgeMembersAndNonIPFramesPassed(t *testing.T) {
	for _, pfil := range [][2]string{{"0", "0"}, {"1", "1"}, {"0", "1"}} {
		h := newBSDHost(t, "br0")
		h.pfil = pfil
		if _, err := h.kernel("br0").Current(); err == nil || !strings.Contains(err.Error(), "net.link.bridge.pfil_member=1") {
			t.Errorf("pfil_member %s pfil_onlyip %s: err = %v", pfil[0], pfil[1], err)
		}
	}
}

func TestFreeBSDLeavesNoHalfBuiltPort(t *testing.T) {
	for _, step := range []string{"name", "group", "addm", "up"} {
		h := newBSDHost(t, "br0")
		h.failOn = step
		err := h.kernel("br0").Apply(bridge.CreatePort{Port: wantPort(1001, netip.MustParseAddr("100.96.0.1"), netip.MustParseAddr("100.96.0.3"), "br0")})
		if err == nil {
			t.Fatalf("%s: no error", step)
		}
		for name := range h.ifs {
			if name != "br0" && name != "igb1" {
				t.Errorf("%s failed and left %s behind", step, name)
			}
		}
		if m := h.ifs["br0"].members; len(m) != 1 {
			t.Errorf("%s failed and left members %v", step, m)
		}
	}
}

func TestFreeBSDSurfacesPfctlFailures(t *testing.T) {
	h := newBSDHost(t, "br0")
	if _, err := h.kernel("br0").Current(); err != nil {
		t.Fatalf("an anchor never loaded is empty: %v", err)
	}
	h.pfErr = errors.New("pfctl: /dev/pf: Permission denied")
	if _, err := h.kernel("br0").Current(); err == nil || !strings.Contains(err.Error(), "Permission denied") {
		t.Fatalf("err = %v", err)
	}
}
