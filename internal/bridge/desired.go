package bridge

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/syncproto"
)

type Peer struct {
	Key     wgtypes.Key
	Address netip.Addr
	// Ciphertext is the Client's ML-KEM ciphertext as Admin relays it.
	Ciphertext string
	// PSK is the WireGuard preshared key derived from Ciphertext; zero until PSKStore.Resolve fills it in.
	PSK wgtypes.Key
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
		PSK       string     `json:"psk"`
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
	if j.MTU < syncproto.MinMTU || j.MTU > syncproto.MaxMTU {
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
		if !psk.ValidCiphertext(p.PSK) {
			return Desired{}, fmt.Errorf("desired state: peer %s has no valid psk ciphertext", p.PublicKey)
		}
		if keys[k] || addrs[p.Address] {
			return Desired{}, fmt.Errorf("desired state: duplicate peer %s (%s)", p.PublicKey, p.Address)
		}
		keys[k], addrs[p.Address] = true, true
		d.Peers = append(d.Peers, Peer{Key: k, Address: p.Address, Ciphertext: p.PSK})
	}
	return d, nil
}

const cacheFile = "desired-state.json"

// LoadDesired reads and caches the desired state in dir. If the source can't
// be read, the last cached state is used so tunnels survive source outages.
func LoadDesired(dir string, read func() ([]byte, error)) (Desired, error) {
	path := filepath.Join(dir, cacheFile)
	data, err := read()
	if err != nil {
		d, cerr := LoadCachedDesired(dir)
		if cerr != nil {
			return Desired{}, fmt.Errorf("desired state unavailable (%w) and %v", err, cerr)
		}
		return d, nil
	}
	d, err := ParseDesired(data)
	if err != nil {
		return Desired{}, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return Desired{}, err
	}
	return d, os.Rename(tmp, path)
}

// LoadCachedDesired returns the last desired state saved by LoadDesired.
func LoadCachedDesired(dir string) (Desired, error) {
	data, err := os.ReadFile(filepath.Join(dir, cacheFile))
	if err != nil {
		return Desired{}, fmt.Errorf("no cached desired state: %w", err)
	}
	return ParseDesired(data)
}
