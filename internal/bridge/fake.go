package bridge

import (
	"maps"
	"net/netip"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Fake is an in-memory Kernel.
type Fake struct {
	cur          Current
	NoHostBridge bool
}

func NewFake() *Fake { return &Fake{} }

func (f *Fake) Current() (Current, error) {
	c := f.cur
	c.Peers = maps.Clone(c.Peers)
	c.VXLAN.FDB = maps.Clone(c.VXLAN.FDB)
	c.HostBridge = !f.NoHostBridge
	return c, nil
}

func (f *Fake) Apply(a Action) error {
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
		f.cur.Peers[a.Key] = PeerState{a.Address, a.Keepalive}
	case RemovePeer:
		delete(f.cur.Peers, a.Key)
	case LinkUp:
		f.cur.Up = true
	case CreateVXLAN:
		f.cur.VXLAN = VXLANState{Exists: true, VNI: VNI, Port: VXLANPort, Local: a.Local, MTU: a.MTU, FDB: map[netip.Addr]bool{}}
	case DeleteVXLAN:
		f.cur.VXLAN = VXLANState{}
	case SetVXLANMTU:
		f.cur.VXLAN.MTU = a.MTU
	case EnslaveVXLAN:
		f.cur.VXLAN.Master = a.Master
	case VXLANUp:
		f.cur.VXLAN.Up = true
	case AddFDB:
		f.cur.VXLAN.FDB[a.Dst] = true
	case DelFDB:
		delete(f.cur.VXLAN.FDB, a.Dst)
	}
	return nil
}
