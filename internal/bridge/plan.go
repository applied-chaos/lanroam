package bridge

import (
	"bytes"
	"net/netip"
	"slices"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/syncproto"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// Plan returns the actions that move cur to the desired state.
func Plan(cfg Config, d Desired, cur Current) []Action {
	var acts []Action
	if !cur.Exists {
		acts = append(acts, CreateLink{})
		cur = Current{Exists: true, VXLAN: cur.VXLAN, Ports: cur.Ports, Rules: cur.Rules, RulesDamaged: cur.RulesDamaged,
			NoBeaconDrop: cur.NoBeaconDrop, NoTunnelFilter: cur.NoTunnelFilter, PortPerDevice: cur.PortPerDevice, Dialled: cur.Dialled}
	}
	if cur.MTU != d.MTU {
		acts = append(acts, SetMTU{d.MTU})
	}
	if cur.Address != d.Address() {
		acts = append(acts, SetAddress{d.Address()})
	}
	if cur.PublicKey != cfg.PrivateKey.PublicKey() || cur.ListenPort != cfg.ListenPort {
		acts = append(acts, ConfigureDevice(cfg))
	}
	want := map[wgtypes.Key]bool{}
	for _, p := range d.Peers {
		want[p.Key] = true
		got, ok := cur.Peers[p.Key]
		ep := dialAddr(p)
		// Left where the Bridge last answered from only while it still does: behind NAT, that port may have gone for good.
		roamed := cur.Dialled == ep && got.Endpoint.IsValid() && time.Since(got.LastHandshake) <= syncproto.ConnectedWithin
		moved := ep.IsValid() && got.Endpoint != ep && !roamed
		if !moved {
			ep = netip.AddrPort{}
		}
		if !ok || got.Address != p.Address || got.Keepalive != d.Keepalive || got.PSK != p.PSK || moved {
			acts = append(acts, SetPeer{p.Key, p.Address, d.Keepalive, p.PSK, ep})
		}
	}
	var stale []wgtypes.Key
	for k := range cur.Peers {
		if !want[k] {
			stale = append(stale, k)
		}
	}
	slices.SortFunc(stale, func(a, b wgtypes.Key) int { return bytes.Compare(a[:], b[:]) })
	for _, k := range stale {
		acts = append(acts, RemovePeer{k})
	}
	if !cur.Up {
		acts = append(acts, LinkUp{})
	}
	// Before the tunnel devices, so they never come up unfiltered.
	acts = append(acts, planRules(cfg, d, cur)...)
	if d.Remote != nil {
		if cur.VXLAN.Exists {
			acts = append(acts, DeleteVXLAN{})
		}
	} else if cur.VXLAN.Exists || !cur.PortPerDevice || slices.ContainsFunc(d.Peers, func(p Peer) bool { return p.Link == nil }) {
		acts = append(acts, planVXLAN(cfg, d, cur.VXLAN)...)
	}
	return append(acts, planPorts(cfg, d, cur.Ports)...)
}

// dialAddr is the resolved endpoint this node dials p at, or invalid if p dials in or its name has not resolved.
func dialAddr(p Peer) netip.AddrPort {
	if l, dials := p.Link.(BridgeLink); dials {
		switch e := l.Endpoint.(type) {
		case DialAddr:
			return netip.AddrPort(e)
		case KeepLastEndpoint:
		}
	}
	return netip.AddrPort{}
}

func planRules(cfg Config, d Desired, cur Current) []Action {
	var want BridgeRules
	dropBeacons := !cur.NoBeaconDrop
	if !cur.NoTunnelFilter {
		want.Tunnel = &TunnelFilter{}
		for _, p := range d.Peers {
			vni := vxlan.VNI
			if p.Link != nil {
				vni = p.Link.portVNI()
			}
			want.Tunnel.Peers = append(want.Tunnel.Peers, TunnelPeer{p.Address, vni})
		}
		want.Tunnel.Peers = normaliseTunnelPeers(want.Tunnel.Peers)
	}
	for _, p := range d.Peers {
		switch l := p.Link.(type) {
		case RemoteBridgeLink:
			want.DropLANBeacons = dropBeacons
			if l.BlockDHCP {
				want.DHCP = append(want.DHCP, DHCPBlock{l.VNI, DHCPFromPort})
			}
		case BridgeLink:
			want.DropLANBeacons = dropBeacons
			if l.BlockDHCP || cfg.BlockDHCP {
				want.DHCP = append(want.DHCP, DHCPBlock{l.VNI, DHCPToPort})
			}
		}
	}
	want.DHCP = normaliseDHCPBlocks(want.DHCP)
	if want.Equal(cur.Rules) && !cur.RulesDamaged {
		return nil
	}
	return []Action{SetBridgeRules{want}}
}

func planPorts(cfg Config, d Desired, cur map[int]Port) []Action {
	var acts []Action
	want := map[int]bool{}
	for _, p := range d.Peers {
		if p.Link == nil {
			continue
		}
		vni := p.Link.portVNI()
		want[vni] = true
		port := Port{VNI: vni, DstPort: vxlan.Port, Local: d.Address().Addr(), Remote: p.Address, Master: cfg.HostBridge,
			MTU: RemoteMTU, RouteMTU: PMTUCheckBypassMTU, Up: true}
		got, ok := cur[vni]
		if ok && got == port {
			continue
		}
		if ok {
			acts = append(acts, DeletePort{got})
		}
		_, remote := p.Link.(BridgeLink)
		acts = append(acts, CreatePort{Port: port, Closed: remote})
	}
	var stale []int
	for vni := range cur {
		if !want[vni] {
			stale = append(stale, vni)
		}
	}
	slices.Sort(stale)
	for _, vni := range stale {
		acts = append(acts, DeletePort{cur[vni]})
	}
	return acts
}

func planVXLAN(cfg Config, d Desired, v VXLANState) []Action {
	var acts []Action
	local, mtu := d.Address().Addr(), d.MTU-vxlan.Overhead
	if v.Exists && (v.VNI != vxlan.VNI || v.Port != vxlan.Port || v.Local != local) {
		acts = append(acts, DeleteVXLAN{})
		v = VXLANState{}
	}
	if !v.Exists {
		acts = append(acts, CreateVXLAN{local, mtu})
		v = VXLANState{Exists: true, MTU: mtu}
	}
	if v.MTU != mtu {
		acts = append(acts, SetVXLANMTU{mtu})
	}
	if v.Master != cfg.HostBridge {
		acts = append(acts, EnslaveVXLAN{cfg.HostBridge})
		v.Hairpin = false
	}
	if !v.Hairpin {
		acts = append(acts, VXLANHairpin{})
	}
	want := map[netip.Addr]bool{}
	for _, p := range d.Peers {
		if p.Link != nil {
			continue
		}
		want[p.Address] = true
		if !v.FDB[p.Address] {
			acts = append(acts, AddFDB{p.Address})
		}
	}
	var stale []netip.Addr
	for a := range v.FDB {
		if !want[a] {
			stale = append(stale, a)
		}
	}
	slices.SortFunc(stale, netip.Addr.Compare)
	for _, a := range stale {
		acts = append(acts, DelFDB{a})
	}
	if !v.Up {
		acts = append(acts, VXLANUp{})
	}
	return acts
}
