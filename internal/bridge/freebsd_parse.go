package bridge

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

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

func memberOf(ifs map[string]*ifInfo) map[string]string {
	m := map[string]string{}
	for name, i := range ifs {
		for _, mem := range i.members {
			m[mem] = name
		}
	}
	return m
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
			ps.Endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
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
