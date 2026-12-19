package bridge

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/psk"
)

// Interface is the only kernel device the Bridge owns.
const Interface = "wg0"

// Fixed VXLAN parameters.
const (
	VXLANInterface = "vxlan10"
	VNI            = 10
	VXLANPort      = 4789
	// vxlan over IPv4 adds 50 bytes to the inner Ethernet frame
	vxlanOverhead = 50

	// RemoteMTU is a Remote bridge link's L2 MTU; its VXLAN packets are fragmented inside WireGuard.
	RemoteMTU = 1500
	// RemoteRouteMTU is locked on the route to the far VTEP. With the wg0 MTU there, the kernel's bridged-tunnel PMTU
	// check answers full frames with Fragmentation Needed; WireGuard sends the larger packet with DF clear instead.
	RemoteRouteMTU = RemoteMTU + vxlanOverhead
	ownedPortPrefix = "lrb"
)

// PortName is the VXLAN device for one Remote bridge link.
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
	Endpoint      netip.Addr // invalid if unknown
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
	CreatePort struct{ Port Port }
	DeletePort struct{ Port Port }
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

// Kernel is the netlink port: the real implementation and an in-memory fake.
type Kernel interface {
	Current() (Current, error)
	Apply(Action) error
}

// Plan returns the actions that move cur to the desired state.
func Plan(cfg Config, d Desired, cur Current) []Action {
	var acts []Action
	if !cur.Exists {
		acts = append(acts, CreateLink{})
		cur = Current{Exists: true, VXLAN: cur.VXLAN, Ports: cur.Ports}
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
		moved := p.Endpoint.IsValid() && got.Endpoint != p.Endpoint.Addr()
		if !ok || got.Address != p.Address || got.Keepalive != d.Keepalive || got.PSK != p.PSK || moved {
			acts = append(acts, SetPeer{p.Key, p.Address, d.Keepalive, p.PSK, p.Endpoint})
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
	if d.Role == RoleRemoteBridge {
		if cur.VXLAN.Exists {
			acts = append(acts, DeleteVXLAN{})
		}
	} else {
		acts = append(acts, planVXLAN(cfg, d, cur.VXLAN)...)
	}
	return append(acts, planPorts(cfg, d, cur.Ports)...)
}

func planPorts(cfg Config, d Desired, cur map[int]Port) []Action {
	var acts []Action
	want := map[int]bool{}
	for _, p := range d.Peers {
		if p.Kind == KindDevice {
			continue
		}
		want[p.VNI] = true
		port := Port{VNI: p.VNI, DstPort: VXLANPort, Local: d.Address().Addr(), Remote: p.Address, Master: cfg.HostBridge,
			MTU: RemoteMTU, RouteMTU: RemoteRouteMTU, Up: true}
		got, ok := cur[p.VNI]
		if ok && got == port {
			continue
		}
		if ok {
			acts = append(acts, DeletePort{got})
		}
		acts = append(acts, CreatePort{port})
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
	local, mtu := d.Address().Addr(), d.MTU-vxlanOverhead
	if v.Exists && (v.VNI != VNI || v.Port != VXLANPort || v.Local != local) {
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
		if p.Kind != KindDevice {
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

// Reconcile applies Plan and returns the actions taken (none when converged).
func Reconcile(k Kernel, cfg Config, d Desired) ([]Action, error) {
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

func loadOrCreateSecret(dir, name string, generate func() (string, error)) (string, error) {
	path := filepath.Join(dir, name)
	if b, err := os.ReadFile(path); err == nil {
		return string(bytes.TrimSpace(b)), nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	secret, err := generate()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// O_EXCL: never overwrite a key another run just created
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return loadOrCreateSecret(dir, name, generate)
	}
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(secret + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	return secret, f.Close()
}
