// Package state keeps each Device's secrets and cached Profile in root-only files.
package state

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/private"
	"github.com/applied-chaos/lanroam/internal/signin"
	"github.com/applied-chaos/lanroam/internal/version"
)

// Profile is the cached connection profile for a Device.
type Profile struct {
	// AccountID and AccountName identify the Account that owns the Network; empty until Admin has sent them.
	AccountID       string `json:"account_id,omitempty"`
	AccountName     string `json:"account_name,omitempty"`
	Endpoint        string `json:"endpoint"`
	BridgePublicKey string `json:"bridge_public_key"`
	// BridgeKEMPublicKey is empty until the Bridge has published its ML-KEM key.
	BridgeKEMPublicKey string `json:"bridge_kem_public_key,omitempty"`
	DeviceAddress      string `json:"device_address"`
	BridgeAddress      string `json:"bridge_address"`
	MTU                int    `json:"mtu"`
	Keepalive          int    `json:"keepalive"`

	RouteMode plan.Mode      `json:"route_mode,omitempty"`
	Routes    []netip.Prefix `json:"routes,omitempty"`
	LocalIPv6 plan.LocalIPv6 `json:"local_ipv6,omitempty"`
	// BlockReconnecting blocks traffic while a Full mode session reconnects.
	BlockReconnecting bool `json:"block_reconnecting,omitempty"`
	BlockLocalLAN     bool `json:"block_local_lan,omitempty"`

	ManagedSettings []plan.ManagedSetting `json:"managed_settings,omitempty"`

	LANIPv4Prefixes []netip.Prefix `json:"lan_ipv4_prefixes,omitempty"`

	MinClientVersion         string `json:"min_client_version,omitempty"`
	RecommendedClientVersion string `json:"recommended_client_version,omitempty"`

	UpdateRequired *version.Requirement `json:"update_required,omitempty"`
	SignIn         *signin.Deadline     `json:"sign_in,omitempty"`

	// UserName and UserEmail identify the signed-in User who enrolled this Device.
	UserName  string `json:"user_name,omitempty"`
	UserEmail string `json:"user_email,omitempty"`
}

// Routing is a Route mode with its extra routes, local IPv6 policy and blocking while reconnecting.
type Routing struct {
	Mode      plan.Mode      `json:"mode"`
	Routes    []netip.Prefix `json:"routes,omitempty"`
	LocalIPv6 plan.LocalIPv6 `json:"local_ipv6,omitempty"`
	// BlockReconnecting is never pending: older Clients did not store it.
	BlockReconnecting bool `json:"-"`
	// BlockLocalLAN is never pending: only the organisation sets it.
	BlockLocalLAN bool `json:"-"`
}

// UnmarshalJSON lifts the mode and routes older Clients stored on the Device into PendingRouting, and defaults
// missing Route mode and local IPv6 settings.
func (d *Device) UnmarshalJSON(b []byte) error {
	type plain Device
	v := struct {
		*plain
		Mode   plan.Mode      `json:"mode"`
		Routes []netip.Prefix `json:"routes"`
	}{plain: (*plain)(d)}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	if d.PendingRouting == nil && v.Mode != "" {
		d.PendingRouting = &Routing{Mode: v.Mode, Routes: v.Routes}
	}
	if d.Profile.RouteMode == "" {
		d.Profile.RouteMode = plan.Full
	}
	if d.Profile.LocalIPv6 == "" {
		d.Profile.LocalIPv6 = plan.BlockIPv6
	}
	return nil
}

// Device is one machine-Network enrolment. The machine holds one per Network.
type Device struct {
	NetworkID      string   `json:"network_id"`
	NetworkName    string   `json:"network_name"`
	DeviceID       string   `json:"device_id"`
	PrivateKey     string   `json:"private_key"`
	PublicKey      string   `json:"public_key"`
	KEMPrivate     string   `json:"kem_private_key,omitempty"` // ML-KEM-768 seed; never leaves the machine
	KEMPublic      string   `json:"kem_public_key,omitempty"`
	PSK            *PSK     `json:"psk,omitempty"`
	RefreshToken   string   `json:"refresh_token"`
	Revoked        bool     `json:"revoked,omitempty"`
	Suspended      bool     `json:"suspended,omitempty"`
	Disabled       bool     `json:"disabled,omitempty"`
	PendingRouting *Routing `json:"pending_routing,omitempty"`
	Profile        Profile  `json:"profile"`

	// MACSeed is the Device ID when the Device was first stored. The bridged MAC derives from it, so a renamed
	// Device keeps its DHCP lease.
	MACSeed string `json:"mac_seed,omitempty"`
	// PreviousNetworkID is set while the Device moves to a new Network ID and cleared once the move is done.
	PreviousNetworkID string `json:"previous_network_id,omitempty"`
}

// Store persists Devices under a root-only directory.
type Store struct {
	dir string
	mu  sync.Mutex // serialises MachineID creation
	// files is held around each file operation: Windows cannot replace or remove a file while it is being read.
	files sync.RWMutex
}

func (s *Store) read(p string) ([]byte, error) {
	s.files.RLock()
	defer s.files.RUnlock()
	return os.ReadFile(p)
}

func (s *Store) write(p string, b []byte) error {
	s.files.Lock()
	defer s.files.Unlock()
	return atomicfile.Write(p, b, 0o600)
}

func (s *Store) remove(p string) error {
	s.files.Lock()
	defer s.files.Unlock()
	return atomicfile.Remove(p)
}

var validID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Open creates dir (and its devices and pending subdirectories) as a private folder, tightening it if it already exists looser,
// pins the MAC seed of any Device stored without one, and removes expired enrolments.
func Open(dir string) (*Store, error) {
	for _, d := range []string{dir, filepath.Join(dir, "devices"), filepath.Join(dir, "pending")} {
		if err := private.Dir(d); err != nil {
			return nil, err
		}
	}
	s := &Store{dir: dir}
	if err := s.pinSeeds(); err != nil {
		return nil, err
	}
	_, _ = s.HasPending() // a leftover that cannot be removed is no reason not to start
	return s, nil
}

func (s *Store) pinSeeds() error {
	ents, err := os.ReadDir(filepath.Join(s.dir, "devices"))
	if err != nil {
		return err
	}
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		d, ok, err := s.Get(id)
		if err != nil {
			return err
		}
		if !ok || d.MACSeed != "" || d.DeviceID == "" {
			continue
		}
		if err := s.Save(d); err != nil {
			return err
		}
	}
	return nil
}

// MachineID returns this install's stable id, creating it on first use.
func (s *Store) MachineID() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := filepath.Join(s.dir, "machine-id")
	if b, err := s.read(p); err == nil && validID.Match(bytes.TrimSpace(b)) {
		return string(bytes.TrimSpace(b)), nil
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	return id, s.write(p, []byte(id+"\n"))
}

// SetLast records the Network to reconnect when the daemon next starts.
func (s *Store) SetLast(networkID string) error {
	if !validID.MatchString(networkID) {
		return fmt.Errorf("invalid network id %q", networkID)
	}
	return s.write(filepath.Join(s.dir, "last-network"), []byte(networkID+"\n"))
}

// Last returns the Network to reconnect, or "" when there is none.
func (s *Store) Last() (string, error) {
	b, err := s.read(filepath.Join(s.dir, "last-network"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	id := string(bytes.TrimSpace(b))
	if err != nil || !validID.MatchString(id) {
		return "", err
	}
	return id, nil
}

// ClearLast forgets the Network to reconnect; absent is not an error.
func (s *Store) ClearLast() error {
	if err := s.remove(filepath.Join(s.dir, "last-network")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Server returns the saved Admin URL, or "" when none is saved.
func (s *Store) Server() (string, error) {
	b, err := s.read(filepath.Join(s.dir, "server"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(bytes.TrimSpace(b)), err
}

// SetServer saves the Admin URL; "" forgets it.
func (s *Store) SetServer(url string) error {
	p := filepath.Join(s.dir, "server")
	if url == "" {
		if err := s.remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return s.write(p, []byte(url+"\n"))
}

// Dir is the state directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(id string) (string, error) {
	if !validID.MatchString(id) {
		return "", fmt.Errorf("invalid network id %q", id)
	}
	return filepath.Join(s.dir, "devices", id+".json"), nil
}

// Save writes d atomically and durably.
func (s *Store) Save(d Device) error {
	p, err := s.path(d.NetworkID)
	if err != nil {
		return err
	}
	if d.MACSeed == "" {
		d.MACSeed = d.DeviceID
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return s.write(p, b)
}

// Get returns the Device for a Network.
func (s *Store) Get(networkID string) (Device, bool, error) {
	p, err := s.path(networkID)
	if err != nil {
		return Device{}, false, nil //nolint:nilerr // no Device can have an invalid Network ID
	}
	b, err := s.read(p)
	if errors.Is(err, os.ErrNotExist) {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, err
	}
	var d Device
	return d, true, json.Unmarshal(b, &d)
}

// List returns all Devices ordered by network name, then ID.
func (s *Store) List() ([]Device, error) {
	ents, err := os.ReadDir(filepath.Join(s.dir, "devices"))
	if err != nil {
		return nil, err
	}
	var out []Device
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		d, ok, err := s.Get(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b Device) int {
		return cmp.Or(strings.Compare(a.NetworkName, b.NetworkName), strings.Compare(a.NetworkID, b.NetworkID))
	})
	return out, nil
}

// Delete removes the Device; absent is not an error.
func (s *Store) Delete(networkID string) error {
	p, err := s.path(networkID)
	if err != nil {
		return err
	}
	if err := s.remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Pending is an enrolment in flight. It is saved before the enrolment token or device code is redeemed, so a crash or
// retry resumes with the same key instead of orphaning a Device in Admin.
type Pending struct {
	Key          string    `json:"key"` // identifies the grant being redeemed
	PrivateKey   string    `json:"private_key"`
	PublicKey    string    `json:"public_key"`
	KEMPrivate   string    `json:"kem_private_key,omitempty"`
	KEMPublic    string    `json:"kem_public_key,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"` // set once the grant is redeemed
	Created      time.Time `json:"created"`
	// Kept because a resumed sign-in refreshes, and a refresh does not name the approver.
	ApproverEmail string `json:"approver_email,omitempty"`
}

func (s *Store) pendingPath(key string) (string, error) {
	if !validID.MatchString(key) {
		return "", fmt.Errorf("invalid pending key %q", key)
	}
	return filepath.Join(s.dir, "pending", key+".json"), nil
}

// SavePending writes p atomically and durably.
func (s *Store) SavePending(p Pending) error {
	path, err := s.pendingPath(p.Key)
	if err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.write(path, b)
}

// GetPending returns the enrolment in flight for key, if any.
func (s *Store) GetPending(key string) (Pending, bool, error) {
	path, err := s.pendingPath(key)
	if err != nil {
		return Pending{}, false, err
	}
	b, err := s.read(path)
	if errors.Is(err, os.ErrNotExist) {
		return Pending{}, false, nil
	}
	if err != nil {
		return Pending{}, false, err
	}
	var p Pending
	return p, true, json.Unmarshal(b, &p)
}

// PendingTTL outlasts any sign-in still in progress. An older record was left by a crash or an abandoned attempt.
const PendingTTL = time.Hour

// HasPending reports whether any enrolment is in flight, removing the records of those that have expired. No sign-in
// may be resuming one meanwhile.
func (s *Store) HasPending() (bool, error) {
	dir := filepath.Join(s.dir, "pending")
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	now, found := time.Now(), false
	for _, e := range ents {
		// Half-written files hold keys too, and carry .json within their name.
		if !e.Type().IsRegular() || !strings.Contains(e.Name(), ".json") {
			continue
		}
		created, valid, err := s.pendingCreated(e)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		// Either way round: a clock set back leaves records from the future.
		if now.Sub(created).Abs() < PendingTTL {
			found = found || valid
			continue
		}
		if err := s.remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return found, nil
}

// pendingCreated returns when the enrolment record in a file was made, or for a file that is not one, when it was written.
func (s *Store) pendingCreated(e os.DirEntry) (created time.Time, valid bool, err error) {
	if key, ok := strings.CutSuffix(e.Name(), ".json"); ok && validID.MatchString(key) {
		b, err := s.read(filepath.Join(s.dir, "pending", e.Name()))
		if err != nil {
			return time.Time{}, false, err
		}
		var p Pending
		if json.Unmarshal(b, &p) == nil && p.Key == key {
			return p.Created, true, nil
		}
	}
	fi, err := e.Info()
	if err != nil {
		return time.Time{}, false, err
	}
	return fi.ModTime(), false, nil
}

// DeletePending removes the enrolment record; absent is not an error.
func (s *Store) DeletePending(key string) error {
	path, err := s.pendingPath(key)
	if err != nil {
		return err
	}
	if err := s.remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
