package bridge

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Interface is the only kernel device the Bridge owns.
const Interface = "wg0"

type Config struct {
	PrivateKey wgtypes.Key
	ListenPort int
}

type PeerState struct {
	Address   netip.Addr // invalid if the peer's allowed IPs are not a single /32
	Keepalive int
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
	}
	RemovePeer struct{ Key wgtypes.Key }
	LinkUp     struct{}
)

func (CreateLink) action()      {}
func (SetMTU) action()          {}
func (SetAddress) action()      {}
func (ConfigureDevice) action() {}
func (SetPeer) action()         {}
func (RemovePeer) action()      {}
func (LinkUp) action()          {}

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
		cur = Current{Exists: true}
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
		if got, ok := cur.Peers[p.Key]; !ok || got.Address != p.Address || got.Keepalive != d.Keepalive {
			acts = append(acts, SetPeer{p.Key, p.Address, d.Keepalive})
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
	return acts
}

// Reconcile applies Plan and returns the actions taken (none when converged).
func Reconcile(k Kernel, cfg Config, d Desired) ([]Action, error) {
	cur, err := k.Current()
	if err != nil {
		return nil, err
	}
	acts := Plan(cfg, d, cur)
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
	path := filepath.Join(dir, "wg.key")
	if b, err := os.ReadFile(path); err == nil {
		return wgtypes.ParseKey(string(bytes.TrimSpace(b)))
	} else if !os.IsNotExist(err) {
		return wgtypes.Key{}, err
	}
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return wgtypes.Key{}, err
	}
	// O_EXCL: never overwrite a key another run just created
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return LoadOrCreateKey(dir)
	}
	if err != nil {
		return wgtypes.Key{}, err
	}
	if _, err := f.WriteString(k.String() + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return wgtypes.Key{}, err
	}
	return k, f.Close()
}
