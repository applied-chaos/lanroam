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

// PeerKind says how a peer joins the Network's L2 segment.
type PeerKind int

const (
	// KindDevice sits behind the Bridge's shared VXLANInterface port.
	KindDevice PeerKind = iota
	// KindRemoteBridge joins a second LAN through its own port on the Bridge's host bridge.
	KindRemoteBridge
	// KindBridge is the Bridge, as seen by a Remote bridge.
	KindBridge
)

type Peer struct {
	Kind    PeerKind
	Key     wgtypes.Key
	Address netip.Addr
	// VNI of the peer's own port; zero for Devices.
	VNI int
	// Endpoint is set only when this node dials the peer.
	Endpoint netip.AddrPort
	// KEMPublicKey is the Bridge's ML-KEM key that a Remote bridge encapsulates its preshared key to.
	KEMPublicKey string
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
	Role      Role
	// Self is a Remote bridge's own address; the Bridge's is always the subnet's first host.
	Self netip.Addr
}

// Role is what this node is in the Network.
type Role int

const (
	RoleBridge Role = iota
	RoleRemoteBridge
)

// Address is this node's VTEP address: a Remote bridge's own, else the Bridge's, the first host in the subnet.
func (d Desired) Address() netip.Prefix {
	if d.Role == RoleRemoteBridge {
		return netip.PrefixFrom(d.Self, d.Subnet.Bits())
	}
	return netip.PrefixFrom(bridgeAddr(d.Subnet), d.Subnet.Bits())
}

func bridgeAddr(subnet netip.Prefix) netip.Addr { return subnet.Addr().Next() }

const maxVNI = 1<<24 - 1

func validPortVNI(vni int) bool { return vni > 0 && vni <= maxVNI && vni != VNI }

type desiredJSON struct {
	Role      string       `json:"role"`
	Subnet    netip.Prefix `json:"subnet"`
	MTU       int          `json:"mtu"`
	Keepalive int          `json:"keepalive"`
	Peers     []struct {
		Kind      string     `json:"kind"`
		VNI       int        `json:"vni"`
		PublicKey string     `json:"public_key"`
		Address   netip.Addr `json:"address"`
		PSK       string     `json:"psk"`
	} `json:"peers"`
	remoteJSON
}

type remoteJSON struct {
	Address netip.Addr `json:"address"`
	VNI     int        `json:"vni"`
	Bridge  *struct {
		PublicKey    string `json:"public_key"`
		Endpoint     string `json:"endpoint"`
		KEMPublicKey string `json:"kem_public_key"`
	} `json:"bridge"`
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
	switch j.Role {
	case "", "bridge":
	case "remote_bridge":
		return parseRemote(j, d)
	default:
		return Desired{}, fmt.Errorf("desired state: unknown role %q", j.Role)
	}
	if j.Address.IsValid() || j.VNI != 0 || j.Bridge != nil {
		return Desired{}, fmt.Errorf("desired state: address, vni and bridge are only for a Remote bridge")
	}
	keys := map[wgtypes.Key]bool{}
	addrs := map[netip.Addr]bool{}
	vnis := map[int]bool{}
	for _, p := range j.Peers {
		k, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			return Desired{}, fmt.Errorf("desired state: peer key %q: %w", p.PublicKey, err)
		}
		if !usableHost(d.Subnet, p.Address) {
			return Desired{}, fmt.Errorf("desired state: peer address %s not a usable host in %s", p.Address, d.Subnet)
		}
		peer := Peer{Key: k, Address: p.Address, Ciphertext: p.PSK}
		switch p.Kind {
		case "", "device":
			if p.VNI != 0 {
				return Desired{}, fmt.Errorf("desired state: device %s has a vni", p.PublicKey)
			}
		case "remote_bridge":
			if !validPortVNI(p.VNI) || vnis[p.VNI] {
				return Desired{}, fmt.Errorf("desired state: remote bridge %s has an invalid or duplicate vni %d", p.PublicKey, p.VNI)
			}
			vnis[p.VNI] = true
			peer.Kind, peer.VNI = KindRemoteBridge, p.VNI
		default:
			return Desired{}, fmt.Errorf("desired state: peer %s has unknown kind %q", p.PublicKey, p.Kind)
		}
		if !psk.ValidCiphertext(p.PSK) {
			return Desired{}, fmt.Errorf("desired state: peer %s has no valid psk ciphertext", p.PublicKey)
		}
		if keys[k] || addrs[p.Address] {
			return Desired{}, fmt.Errorf("desired state: duplicate peer %s (%s)", p.PublicKey, p.Address)
		}
		keys[k], addrs[p.Address] = true, true
		d.Peers = append(d.Peers, peer)
	}
	return d, nil
}

func usableHost(subnet netip.Prefix, a netip.Addr) bool {
	return subnet.Contains(a) && a != bridgeAddr(subnet) && a != subnet.Addr()
}

func parseRemote(j desiredJSON, d Desired) (Desired, error) {
	if j.Peers != nil || j.Bridge == nil {
		return Desired{}, fmt.Errorf("desired state: a Remote bridge has one bridge and no peers")
	}
	if !usableHost(d.Subnet, j.Address) {
		return Desired{}, fmt.Errorf("desired state: remote bridge address %s not a usable host in %s", j.Address, d.Subnet)
	}
	if !validPortVNI(j.VNI) {
		return Desired{}, fmt.Errorf("desired state: remote bridge vni %d invalid", j.VNI)
	}
	k, err := wgtypes.ParseKey(j.Bridge.PublicKey)
	if err != nil {
		return Desired{}, fmt.Errorf("desired state: bridge key %q: %w", j.Bridge.PublicKey, err)
	}
	ep, err := netip.ParseAddrPort(j.Bridge.Endpoint)
	if err != nil {
		return Desired{}, fmt.Errorf("desired state: bridge endpoint: %w", err)
	}
	if j.Bridge.KEMPublicKey == "" {
		return Desired{}, fmt.Errorf("desired state: bridge kem_public_key missing")
	}
	d.Role, d.Self = RoleRemoteBridge, j.Address
	d.Peers = []Peer{{Kind: KindBridge, Key: k, Address: bridgeAddr(d.Subnet), VNI: j.VNI, Endpoint: ep, KEMPublicKey: j.Bridge.KEMPublicKey}}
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
