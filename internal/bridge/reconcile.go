package bridge

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/private"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// Interface is the only kernel device the Bridge owns.
const Interface = "wg0"

// Fixed VXLAN parameters.
const (
	VXLANInterface = "vxlan10"

	// RemoteMTU is a Remote bridge link's L2 MTU; its VXLAN packets are fragmented inside WireGuard.
	RemoteMTU = 1500
	// Below 576 inner bytes the kernel's bridged-tunnel PMTU check lets full frames through to fragment inside WireGuard.
	PMTUCheckBypassMTU = 575 + vxlan.Overhead
	ownedPortPrefix    = "lrb"
)

func PortName(vni int) string { return fmt.Sprintf("%s%d", ownedPortPrefix, vni) }

// Port is one Remote bridge link: a VXLAN device with a single far VTEP, on the host bridge. Hairpin stays off, so
// a frame is never sent back into the LAN it came from.
type Port struct {
	VNI, DstPort  int
	Local, Remote netip.Addr
	Master        string
	MTU           int
	RouteMTU      int // of the route to Remote; zero if none
	Up, Hairpin   bool
}

type Config struct {
	PrivateKey wgtypes.Key
	ListenPort int
	HostBridge string
	// BlockDHCP is this node's own config turning DHCP blocking on at a Remote bridge; it can only tighten Admin's setting.
	BlockDHCP bool
}

// DHCPDirection is which way a DHCPBlock drops DHCP server traffic on a Remote bridge link.
type DHCPDirection string

const (
	// DHCPFromPort drops what arrives on the port: the Bridge dropping a Remote bridge's LAN.
	DHCPFromPort DHCPDirection = "from"
	// DHCPToPort drops what is about to leave through the port: a Remote bridge dropping its own LAN towards the Bridge.
	DHCPToPort DHCPDirection = "to"
)

// DHCPBlock drops DHCP server traffic (UDP source port 67 over IPv4, 547 over IPv6) on one Remote bridge link.
type DHCPBlock struct {
	VNI int
	Dir DHCPDirection
}

func parseDHCPBlock(comment string) (DHCPBlock, bool) {
	f := strings.Fields(comment)
	if len(f) != 3 || f[0] != "lanroam" {
		return DHCPBlock{}, false
	}
	vni, err := strconv.Atoi(f[2])
	dir := DHCPDirection(f[1])
	if err != nil || (dir != DHCPFromPort && dir != DHCPToPort) {
		return DHCPBlock{}, false
	}
	return DHCPBlock{VNI: vni, Dir: dir}, true
}

func normaliseDHCPBlocks(b []DHCPBlock) []DHCPBlock {
	slices.SortFunc(b, func(x, y DHCPBlock) int {
		if c := cmp.Compare(x.VNI, y.VNI); c != 0 {
			return c
		}
		return cmp.Compare(x.Dir, y.Dir)
	})
	return slices.Compact(b)
}

// VXLANState is the kernel state of the shared vxlan device.
type VXLANState struct {
	Exists bool
	Up     bool
	MTU    int
	VNI    int
	Port   int
	Local  netip.Addr
	Master string
	// Hairpin sends frames back out the port they came in on: every Device sits behind this one port.
	Hairpin bool
	FDB     map[netip.Addr]bool // head-end replication entries by remote VTEP
}

type PeerState struct {
	Address   netip.Addr // invalid if the peer's allowed IPs are not a single /32
	Keepalive int
	PSK       wgtypes.Key // zero if none

	// Counters for status reports; the reconciler ignores them.
	LastHandshake time.Time // zero if never
	Rx, Tx        uint64
	Endpoint      netip.AddrPort // invalid if unknown
}

// Current is the kernel state of the owned device.
type Current struct {
	Exists     bool
	Up         bool
	MTU        int
	Address    netip.Prefix // invalid if none
	ListenPort int
	PublicKey  wgtypes.Key // zero if no private key set
	Peers      map[wgtypes.Key]PeerState
	HostBridge bool           // the configured host bridge exists
	LAN        []netip.Prefix // addresses on the host bridge, as configured
	VXLAN      VXLANState
	Ports      map[int]Port // owned Remote bridge ports by VNI
	Rules      BridgeRules
	// RulesDamaged is set when the kernel's rules are not exactly those Rules needs.
	RulesDamaged bool
	// NoBeaconDrop is a kernel that cannot drop beacons heard on LAN ports.
	NoBeaconDrop bool
	// NoTunnelFilter is a kernel whose tunnel devices each take only their own peer's traffic.
	NoTunnelFilter bool
}

// TunnelPeer is the one source address allowed to send on a tunnel number.
type TunnelPeer struct {
	Address netip.Addr
	VNI     int
}

// TunnelFilter drops all VXLAN traffic to this computer except what arrives on Interface from Peers.
type TunnelFilter struct{ Peers []TunnelPeer }

func normaliseTunnelPeers(p []TunnelPeer) []TunnelPeer {
	slices.SortFunc(p, func(x, y TunnelPeer) int {
		return cmp.Or(x.Address.Compare(y.Address), cmp.Compare(x.VNI, y.VNI))
	})
	return slices.Compact(p)
}

// BridgeRules are this node's firewall rules.
type BridgeRules struct {
	DHCP []DHCPBlock
	// DropLANBeacons stops a loop guard beacon heard on a LAN port going round the loop again, which would flood it.
	DropLANBeacons bool
	// Tunnel is nil where the tunnel port is unfiltered.
	Tunnel *TunnelFilter
}

func (r BridgeRules) Equal(o BridgeRules) bool {
	return r.DropLANBeacons == o.DropLANBeacons && slices.Equal(r.DHCP, o.DHCP) &&
		(r.Tunnel == nil) == (o.Tunnel == nil) && (r.Tunnel == nil || slices.Equal(r.Tunnel.Peers, o.Tunnel.Peers))
}

type Action interface{ action() }

type (
	CreateLink      struct{}
	SetMTU          struct{ MTU int }
	SetAddress      struct{ Address netip.Prefix }
	ConfigureDevice Config
	SetPeer         struct {
		Key       wgtypes.Key
		Address   netip.Addr
		Keepalive int
		PSK       wgtypes.Key
		Endpoint  netip.AddrPort // zero leaves the peer to dial in
	}
	RemovePeer struct{ Key wgtypes.Key }
	LinkUp     struct{}

	CreateVXLAN struct {
		Local netip.Addr
		MTU   int
	}
	DeleteVXLAN  struct{}
	SetVXLANMTU  struct{ MTU int }
	EnslaveVXLAN struct{ Master string }
	VXLANHairpin struct{}
	VXLANUp      struct{}
	AddFDB       struct{ Dst netip.Addr }
	DelFDB       struct{ Dst netip.Addr }

	// CreatePort builds the whole port, so any drift is fixed by DeletePort then CreatePort.
	// Closed leaves it to the loop guard to open the port, where the OS can.
	CreatePort struct {
		Port   Port
		Closed bool
	}
	DeletePort struct{ Port Port }

	// SetBridgeRules replaces every firewall rule at once.
	SetBridgeRules struct{ Rules BridgeRules }
)

func (CreateLink) action()      {}
func (SetMTU) action()          {}
func (SetAddress) action()      {}
func (ConfigureDevice) action() {}
func (SetPeer) action()         {}
func (RemovePeer) action()      {}
func (LinkUp) action()          {}
func (CreateVXLAN) action()     {}
func (DeleteVXLAN) action()     {}
func (SetVXLANMTU) action()     {}
func (EnslaveVXLAN) action()    {}
func (VXLANHairpin) action()    {}
func (VXLANUp) action()         {}
func (AddFDB) action()          {}
func (DelFDB) action()          {}
func (CreatePort) action()      {}
func (DeletePort) action()      {}
func (SetBridgeRules) action()  {}

// Kernel is the reconciler's port to the OS: one implementation per kernel and an in-memory fake.
type Kernel interface {
	Current() (Current, error)
	// Peers lists the WireGuard peers alone, so they can be removed when the rest of Current cannot be read.
	Peers() ([]wgtypes.Key, error)
	Apply(Action) error
}

// OSKernel is the running OS's Kernel, opened by OpenKernel.
type OSKernel interface {
	Kernel
	Close() error
}

// Plan returns the actions that move cur to the desired state.
func Plan(cfg Config, d Desired, cur Current) []Action {
	var acts []Action
	if !cur.Exists {
		acts = append(acts, CreateLink{})
		cur = Current{Exists: true, VXLAN: cur.VXLAN, Ports: cur.Ports, Rules: cur.Rules, RulesDamaged: cur.RulesDamaged,
			NoBeaconDrop: cur.NoBeaconDrop, NoTunnelFilter: cur.NoTunnelFilter}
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
		var ep netip.AddrPort
		if l, dials := p.Link.(BridgeLink); dials {
			switch e := l.Endpoint.(type) {
			case DialAddr:
				ep = netip.AddrPort(e)
			case KeepLastEndpoint:
			}
		}
		moved := ep.IsValid() && got.Endpoint != ep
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
	} else {
		acts = append(acts, planVXLAN(cfg, d, cur.VXLAN)...)
	}
	return append(acts, planPorts(cfg, d, cur.Ports)...)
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

// Check returns the actions still needed, refusing if the host bridge is missing.
func Check(k Kernel, cfg Config, d Desired) ([]Action, error) {
	cur, err := k.Current()
	if err != nil {
		return nil, err
	}
	if !cur.HostBridge {
		return nil, fmt.Errorf("host bridge %q does not exist: create it and add the LAN NIC before starting the Bridge", cfg.HostBridge)
	}
	return Plan(cfg, d, cur), nil
}

// Health errors unless the kernel already matches the desired state.
func Health(k Kernel, cfg Config, d Desired) error {
	acts, err := Check(k, cfg, d)
	if err != nil {
		return err
	}
	if len(acts) > 0 {
		return fmt.Errorf("kernel state differs from desired: %d pending actions, first %T", len(acts), acts[0])
	}
	return nil
}

// RemoveStalePeers removes the peers d does not list and returns how many went. Run it before any step that can fail
// for another reason, so a revoked Device is always disconnected.
func RemoveStalePeers(k Kernel, d Desired) (int, error) {
	keys, err := k.Peers()
	if err != nil {
		return 0, fmt.Errorf("listing peers: %w", err)
	}
	removed := 0
	var errs []error
	for _, key := range keys {
		if slices.ContainsFunc(d.Peers, func(p Peer) bool { return p.Key == key }) {
			continue
		}
		if err := k.Apply(RemovePeer{key}); err != nil {
			errs = append(errs, fmt.Errorf("removing peer %s: %w", key, err))
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// Forget deletes the saved desired state, then removes every peer. That order means a restart part way through finds no
// saved state, so RemoveUnsavedPeers finishes the job.
func Forget(k Kernel, dir string) error {
	deleteErr := deleteDesired(dir)
	_, removeErr := RemoveStalePeers(k, Desired{})
	return errors.Join(deleteErr, removeErr)
}

// RemoveUnsavedPeers removes every peer if dir has no saved desired state. A state that cannot be read keeps them.
func RemoveUnsavedPeers(k Kernel, dir string) error {
	if _, err := os.Stat(filepath.Join(dir, cacheFile)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, err := RemoveStalePeers(k, Desired{})
	return err
}

// Reconcile applies Plan and returns the actions taken (none when converged).
func Reconcile(k Kernel, cfg Config, d Desired) ([]Action, error) {
	for _, p := range d.Peers {
		if _, dials := p.Link.(BridgeLink); dials && p.PSK == (wgtypes.Key{}) {
			return nil, errors.New("refusing to connect to the Bridge without a preshared key")
		}
	}
	acts, err := Check(k, cfg, d)
	if err != nil {
		return nil, err
	}
	for _, a := range acts {
		if err := k.Apply(a); err != nil {
			return acts, fmt.Errorf("apply %T: %w", a, err)
		}
	}
	return acts, nil
}

// LoadOrCreateKey returns the Bridge's WireGuard key, creating it on first run.
// It is only ever stored in dir.
func LoadOrCreateKey(dir string) (wgtypes.Key, error) {
	s, err := loadOrCreateSecret(dir, "wg.key", func() (string, error) {
		k, err := wgtypes.GeneratePrivateKey()
		return k.String(), err
	})
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.ParseKey(s)
}

// LoadOrCreateKEMKey returns the Bridge's base64 ML-KEM-768 private key, creating it on first run.
// It is only ever stored in dir; the public half goes to Admin in the status.
func LoadOrCreateKEMKey(dir string) (string, error) {
	return loadOrCreateSecret(dir, "kem.key", func() (string, error) {
		priv, _, err := psk.Generate()
		return priv, err
	})
}

// LoadKey returns the Bridge's WireGuard key, and an error if there is none yet.
func LoadKey(dir string) (wgtypes.Key, error) {
	s, err := loadSecret(dir, "wg.key")
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.ParseKey(s)
}

// LoadKEMKey returns the Bridge's base64 ML-KEM-768 private key, and an error if there is none yet.
func LoadKEMKey(dir string) (string, error) { return loadSecret(dir, "kem.key") }

func loadSecret(dir, name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	return string(bytes.TrimSpace(b)), err
}

// secretTries covers another run making the file between this run's read and its link.
const secretTries = 3

func loadOrCreateSecret(dir, name string, generate func() (string, error)) (string, error) {
	var err error
	for range secretTries {
		var s string
		if s, err = loadSecret(dir, name); !errors.Is(err, os.ErrNotExist) {
			return s, err
		}
		if s, err = createSecret(dir, name, generate); !errors.Is(err, os.ErrExist) {
			return s, err
		}
	}
	return "", fmt.Errorf("%s can be neither read nor created: %w", filepath.Join(dir, name), err)
}

// createSecret links a finished file into place, so no run reads half a key or overwrites one another run just made.
func createSecret(dir, name string, generate func() (string, error)) (string, error) {
	secret, err := generate()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, "."+name+".tmp-"+rand.Text())
	f, err := private.Create(tmp)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(secret + "\n")
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Link(tmp, filepath.Join(dir, name))
	}
	// Remove also syncs the folder, which puts the link on disk.
	if err = errors.Join(err, atomicfile.Remove(tmp)); err != nil {
		return "", err
	}
	return secret, nil
}
