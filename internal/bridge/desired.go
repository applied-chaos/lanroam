package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/endpoint"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/syncproto"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// Link is a peer's own VXLAN port: RemoteBridgeLink or BridgeLink. A Device has none and sits behind VXLANInterface.
type Link interface{ portVNI() int }

// RemoteBridgeLink is the Bridge's port to a Remote bridge.
type RemoteBridgeLink struct {
	VNI int
	// BlockDHCP drops DHCP server traffic arriving from the Remote bridge.
	BlockDHCP bool
}

// BridgeLink is a Remote bridge's port to the Bridge, which it dials and encapsulates its preshared key to.
type BridgeLink struct {
	VNI          int
	Endpoint     Dial
	KEMPublicKey string
	// BlockDHCP drops DHCP server traffic from the LAN towards the Bridge, as Admin sets it; Config.BlockDHCP can only add to it.
	BlockDHCP bool
}

// Dial is where a Remote bridge sends to its Bridge: DialAddr, or KeepLastEndpoint while its name has not resolved.
type Dial interface{ dial() }

type DialAddr netip.AddrPort

type KeepLastEndpoint struct{}

func (DialAddr) dial()         {}
func (KeepLastEndpoint) dial() {}

func (l RemoteBridgeLink) portVNI() int { return l.VNI }
func (l BridgeLink) portVNI() int       { return l.VNI }

type Peer struct {
	Key     wgtypes.Key
	Address netip.Addr
	Link    Link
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
	// Remote makes this node a Remote bridge; nil makes it the Bridge.
	Remote *RemoteBridge
}

type RemoteBridge struct {
	Self   netip.Addr
	Bridge endpoint.HostPort
}

type Role string

const (
	RoleBridge       Role = "bridge"
	RoleRemoteBridge Role = "remote_bridge"
)

func (d Desired) Role() Role {
	if d.Remote != nil {
		return RoleRemoteBridge
	}
	return RoleBridge
}

// Address is this node's VTEP address.
func (d Desired) Address() netip.Prefix {
	self := bridgeAddr(d.Subnet)
	if d.Remote != nil {
		self = d.Remote.Self
	}
	return netip.PrefixFrom(self, d.Subnet.Bits())
}

func bridgeAddr(subnet netip.Prefix) netip.Addr { return subnet.Addr().Next() }

// minSubnetBits is the widest private range, 10.0.0.0/8; anything wider would route the internet into the tunnel.
const minSubnetBits = 8

const maxVNI = 1<<24 - 1

func validPortVNI(vni int) bool { return vni > 0 && vni <= maxVNI && vni != vxlan.VNI }

type desiredJSON struct {
	Role      string       `json:"role"`
	Subnet    netip.Prefix `json:"subnet"`
	MTU       int          `json:"mtu"`
	Keepalive int          `json:"keepalive"`
	Peers     []struct {
		Kind      string     `json:"kind"`
		VNI       int        `json:"vni"`
		BlockDHCP *bool      `json:"block_dhcp"`
		PublicKey string     `json:"public_key"`
		Address   netip.Addr `json:"address"`
		PSK       string     `json:"psk"`
	} `json:"peers"`
	remoteJSON
}

type remoteJSON struct {
	Address   netip.Addr `json:"address"`
	VNI       int        `json:"vni"`
	BlockDHCP *bool      `json:"block_dhcp"`
	Bridge    *struct {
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
	if !j.Subnet.IsValid() || !j.Subnet.Addr().Is4() || j.Subnet.Bits() < minSubnetBits || j.Subnet.Bits() > 30 {
		return Desired{}, fmt.Errorf("desired state: invalid IPv4 subnet %q", j.Subnet)
	}
	if j.MTU < syncproto.MinMTU || j.MTU > syncproto.MaxMTU {
		return Desired{}, fmt.Errorf("desired state: mtu %d out of range", j.MTU)
	}
	if j.Keepalive < 0 || j.Keepalive > 65535 {
		return Desired{}, fmt.Errorf("desired state: keepalive %d out of range", j.Keepalive)
	}
	d := Desired{Subnet: j.Subnet.Masked(), MTU: j.MTU, Keepalive: j.Keepalive}
	switch Role(j.Role) {
	case "", RoleBridge:
	case RoleRemoteBridge:
		return parseRemote(j, d)
	default:
		return Desired{}, fmt.Errorf("desired state: unknown role %q", j.Role)
	}
	if j.Address.IsValid() || j.VNI != 0 || j.Bridge != nil || j.BlockDHCP != nil {
		return Desired{}, fmt.Errorf("desired state: address, vni, block_dhcp and bridge are only for a Remote bridge")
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
			if p.VNI != 0 || p.BlockDHCP != nil {
				return Desired{}, fmt.Errorf("desired state: device %s has a vni or block_dhcp", p.PublicKey)
			}
		case "remote_bridge":
			if !validPortVNI(p.VNI) || vnis[p.VNI] {
				return Desired{}, fmt.Errorf("desired state: remote bridge %s has an invalid or duplicate vni %d", p.PublicKey, p.VNI)
			}
			vnis[p.VNI] = true
			peer.Link = RemoteBridgeLink{VNI: p.VNI, BlockDHCP: blockDHCPDefaultOn(p.BlockDHCP)}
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

func blockDHCPDefaultOn(v *bool) bool { return v == nil || *v }

func usableHost(subnet netip.Prefix, a netip.Addr) bool {
	return subnet.Contains(a) && a != bridgeAddr(subnet) && a != subnet.Addr() && subnet.Contains(a.Next())
}

func parseRemote(j desiredJSON, d Desired) (Desired, error) {
	if len(j.Peers) != 0 || j.Bridge == nil {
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
	ep, err := endpoint.Parse(j.Bridge.Endpoint)
	if err != nil {
		return Desired{}, fmt.Errorf("desired state: %w", err)
	}
	if j.Bridge.KEMPublicKey == "" {
		return Desired{}, fmt.Errorf("desired state: bridge kem_public_key missing")
	}
	d.Remote = &RemoteBridge{j.Address, ep}
	d.Peers = []Peer{{Key: k, Address: bridgeAddr(d.Subnet), Link: BridgeLink{VNI: j.VNI, Endpoint: KeepLastEndpoint{}, KEMPublicKey: j.Bridge.KEMPublicKey, BlockDHCP: blockDHCPDefaultOn(j.BlockDHCP)}}}
	return d, nil
}

// ResolveEndpoint looks up a Remote bridge's Bridge endpoint as a Device does; on failure the tunnel keeps its last address.
func (d Desired) ResolveEndpoint(ctx context.Context) (Desired, error) {
	b, l, err := remoteBridgePeer(d)
	if err != nil {
		return d, nil //nolint:nilerr // not a Remote bridge, so there is nothing to look up
	}
	ep, err := d.Remote.Bridge.Resolve(ctx)
	if err != nil {
		return d, err
	}
	l.Endpoint = DialAddr(ep)
	b.Link = l
	d.Peers = []Peer{b}
	return d, nil
}

const cacheFile = "desired-state.json"

// ErrNotCached means a desired state was read but could not be cached.
var ErrNotCached = errors.New("caching the desired state failed")

// LoadDesired reads and caches the desired state in dir. If the source can't
// be read, the last cached state is used so tunnels survive source outages.
// The state is still good when the error is ErrNotCached.
func LoadDesired(dir string, read func() ([]byte, error)) (Desired, error) {
	data, err := read()
	if err != nil {
		d, cerr := LoadCachedDesired(dir)
		if cerr != nil {
			return Desired{}, fmt.Errorf("desired state unavailable (%w) and %w", err, cerr)
		}
		return d, nil
	}
	d, err := ParseDesired(data)
	if err != nil {
		return Desired{}, err
	}
	if err := saveDesired(dir, data); err != nil {
		return d, fmt.Errorf("%w: %w", ErrNotCached, err)
	}
	return d, nil
}

func saveDesired(dir string, data []byte) error {
	return atomicfile.Write(filepath.Join(dir, cacheFile), data, 0o600)
}

func deleteDesired(dir string) error {
	names := []string{cacheFile}
	// A crash while saving leaves a copy; versions before atomicfile named theirs without the dot.
	for _, pattern := range []string{"." + cacheFile + ".tmp-*", cacheFile + ".tmp"} {
		left, err := fs.Glob(os.DirFS(dir), pattern)
		if err != nil {
			return err
		}
		names = append(names, left...)
	}
	for _, n := range names {
		if err := atomicfile.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("deleting the saved desired state: %w", err)
		}
	}
	return nil
}

// LoadCachedDesired returns the last desired state saved by LoadDesired.
func LoadCachedDesired(dir string) (Desired, error) {
	data, err := os.ReadFile(filepath.Join(dir, cacheFile))
	if err != nil {
		return Desired{}, fmt.Errorf("no cached desired state: %w", err)
	}
	return ParseDesired(data)
}
