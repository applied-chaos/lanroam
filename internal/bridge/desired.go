package bridge

import (
	"encoding/json"
	"fmt"
	"net/netip"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Peer struct {
	Key     wgtypes.Key
	Address netip.Addr
}

// Desired is the validated full state Admin (or a local file) asks for.
type Desired struct {
	Subnet    netip.Prefix
	MTU       int
	Keepalive int
	Peers     []Peer
}

// Address is the Bridge's own VTEP address: the first host in the subnet.
func (d Desired) Address() netip.Prefix {
	return netip.PrefixFrom(d.Subnet.Addr().Next(), d.Subnet.Bits())
}

type desiredJSON struct {
	Subnet    netip.Prefix `json:"subnet"`
	MTU       int          `json:"mtu"`
	Keepalive int          `json:"keepalive"`
	Peers     []struct {
		PublicKey string     `json:"public_key"`
		Address   netip.Addr `json:"address"`
	} `json:"peers"`
}

func ParseDesired(data []byte) (Desired, error) {
	var j desiredJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return Desired{}, fmt.Errorf("desired state: %w", err)
	}
	if !j.Subnet.IsValid() || !j.Subnet.Addr().Is4() || j.Subnet.Bits() > 30 {
		return Desired{}, fmt.Errorf("desired state: invalid IPv4 subnet %q", j.Subnet)
	}
	if j.MTU < 576 || j.MTU > 1500 {
		return Desired{}, fmt.Errorf("desired state: mtu %d out of range", j.MTU)
	}
	if j.Keepalive < 0 || j.Keepalive > 65535 {
		return Desired{}, fmt.Errorf("desired state: keepalive %d out of range", j.Keepalive)
	}
	d := Desired{Subnet: j.Subnet.Masked(), MTU: j.MTU, Keepalive: j.Keepalive}
	bridge := d.Address().Addr()
	keys := map[wgtypes.Key]bool{}
	addrs := map[netip.Addr]bool{}
	for _, p := range j.Peers {
		k, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			return Desired{}, fmt.Errorf("desired state: peer key %q: %w", p.PublicKey, err)
		}
		if !d.Subnet.Contains(p.Address) || p.Address == bridge || p.Address == d.Subnet.Addr() {
			return Desired{}, fmt.Errorf("desired state: peer address %s not a usable host in %s", p.Address, d.Subnet)
		}
		if keys[k] || addrs[p.Address] {
			return Desired{}, fmt.Errorf("desired state: duplicate peer %s (%s)", p.PublicKey, p.Address)
		}
		keys[k], addrs[p.Address] = true, true
		d.Peers = append(d.Peers, Peer{Key: k, Address: p.Address})
	}
	return d, nil
}
