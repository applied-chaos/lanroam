package bridge

import (
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// Fake is an in-memory Kernel.
type Fake struct {
	mu           sync.Mutex
	cur          Current
	NoHostBridge bool
	LAN          []netip.Prefix // host bridge addresses Current reports
}

func NewFake() *Fake { return &Fake{} }

func (f *Fake) Current() (Current, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.cur
	c.Peers = maps.Clone(c.Peers)
	c.VXLAN.FDB = maps.Clone(c.VXLAN.FDB)
	c.Ports = maps.Clone(c.Ports)
	c.Rules.DHCP = slices.Clone(c.Rules.DHCP)
	c.HostBridge = !f.NoHostBridge
	c.LAN = f.LAN
	return c, nil
}

func (f *Fake) Peers() ([]wgtypes.Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Collect(maps.Keys(f.cur.Peers)), nil
}

// SetStats sets a peer's counters, as WireGuard would after traffic.
func (f *Fake) SetStats(key wgtypes.Key, handshake time.Time, rx, tx uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ps := f.cur.Peers[key]
	ps.LastHandshake, ps.Rx, ps.Tx = handshake, rx, tx
	f.cur.Peers[key] = ps
}

// SetEndpoint sets the address and port a peer's traffic arrives from.
func (f *Fake) SetEndpoint(key wgtypes.Key, from netip.AddrPort) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ps := f.cur.Peers[key]
	ps.Endpoint = from
	f.cur.Peers[key] = ps
}

func (f *Fake) Apply(a Action) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch a := a.(type) {
	case CreateLink:
		f.cur.Exists = true
		f.cur.Peers = map[wgtypes.Key]PeerState{}
	case SetMTU:
		f.cur.MTU = a.MTU
	case SetAddress:
		f.cur.Address = a.Address
	case ConfigureDevice:
		f.cur.PublicKey = a.PrivateKey.PublicKey()
		f.cur.ListenPort = a.ListenPort
	case SetPeer:
		ps := f.cur.Peers[a.Key]
		ps.Address, ps.Keepalive, ps.PSK = a.Address, a.Keepalive, a.PSK
		if a.Endpoint.IsValid() {
			ps.Endpoint = a.Endpoint
		}
		f.cur.Peers[a.Key] = ps
	case RemovePeer:
		delete(f.cur.Peers, a.Key)
	case LinkUp:
		f.cur.Up = true
	case CreateVXLAN:
		f.cur.VXLAN = VXLANState{Exists: true, VNI: vxlan.VNI, Port: vxlan.Port, Local: a.Local, MTU: a.MTU, FDB: map[netip.Addr]bool{}}
	case DeleteVXLAN:
		f.cur.VXLAN = VXLANState{}
	case SetVXLANMTU:
		f.cur.VXLAN.MTU = a.MTU
	case EnslaveVXLAN:
		f.cur.VXLAN.Master, f.cur.VXLAN.Hairpin = a.Master, false
	case VXLANHairpin:
		f.cur.VXLAN.Hairpin = true
	case VXLANUp:
		f.cur.VXLAN.Up = true
	case AddFDB:
		f.cur.VXLAN.FDB[a.Dst] = true
	case DelFDB:
		delete(f.cur.VXLAN.FDB, a.Dst)
	case CreatePort:
		if f.cur.Ports == nil {
			f.cur.Ports = map[int]Port{}
		}
		f.cur.Ports[a.Port.VNI] = a.Port
	case DeletePort:
		delete(f.cur.Ports, a.Port.VNI)
	case SetBridgeRules:
		f.cur.Rules = BridgeRules{DHCP: slices.Clone(a.Rules.DHCP), DropLANBeacons: a.Rules.DropLANBeacons, Tunnel: a.Rules.Tunnel}
	}
	return nil
}
