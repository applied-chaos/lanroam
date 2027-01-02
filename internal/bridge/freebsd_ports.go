package bridge

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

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
	return x.vni == vxlan.VNI && x.remote.Port() == vxlan.Port && x.local.Addr() == s.local &&
		p.master == s.master && p.info.up && rdr[x.remote.Addr()] == p.localPort
}

type devicePort struct {
	name      string
	localPort uint16
	info      *ifInfo
	master    string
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
		v = VXLANState{Exists: true, Up: s.up, VNI: vxlan.VNI, Port: vxlan.Port, Local: s.local, Master: s.master,
			Hairpin: true, FDB: v.FDB}
	}
	for _, p := range ports {
		if s.matches(p, rdr) {
			v.FDB[p.info.vxlan.remote.Addr()] = true
		}
	}
	return v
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
	err := f.createVXLAN(fmt.Sprintf("%s%d", devicePortPrefix, n), vxlan.VNI, netip.AddrPortFrom(s.local, uint16(devicePortBase+n)),
		netip.AddrPortFrom(dst, vxlan.Port), s.master)
	if err != nil {
		return err
	}
	return f.reloadRules()
}

type bridgeMembers struct {
	tunnels []tunnelPort
	lan     map[string]int
	paused  map[string]bool
}

// membersOf sorts the host bridge's ports; Device ports are neither LAN nor tunnel. A port that came or went between
// the two lookups is left for the next call.
func membersOf(ifs map[string]*ifInfo, hostBridge string, index func(name string) (int, bool)) (bridgeMembers, error) {
	hb := ifs[hostBridge]
	if hb == nil {
		return bridgeMembers{}, fmt.Errorf("host bridge %q does not exist", hostBridge)
	}
	m := bridgeMembers{lan: map[string]int{}, paused: map[string]bool{}}
	for _, name := range hb.members {
		info := ifs[name]
		i, ok := index(name)
		if info == nil || !ok || strings.HasPrefix(name, devicePortPrefix) {
			continue
		}
		if strings.HasPrefix(name, ownedPortPrefix) && info.vxlan != nil {
			m.tunnels = append(m.tunnels, tunnelPort{name, i, info.vxlan.vni})
			m.paused[name] = info.inGroup(loopPausedGroup)
		} else {
			m.lan[name] = i
		}
	}
	return m, nil
}
