package bridge

import (
	"maps"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Fake is an in-memory Kernel.
type Fake struct{ cur Current }

func NewFake() *Fake { return &Fake{} }

func (f *Fake) Current() (Current, error) {
	c := f.cur
	c.Peers = maps.Clone(c.Peers)
	return c, nil
}

func (f *Fake) Apply(a Action) error {
	switch a := a.(type) {
	case CreateLink:
		f.cur = Current{Exists: true, Peers: map[wgtypes.Key]PeerState{}}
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
	}
	return nil
}
