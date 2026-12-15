// Package state keeps each Device's secrets and cached Profile in root-only files.
package state

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/plan"
)

// Profile is the cached connection profile for a Device.
type Profile struct {
	Endpoint        string `json:"endpoint"`
	BridgePublicKey string `json:"bridge_public_key"`
	DeviceAddress   string `json:"device_address"`
	BridgeAddress   string `json:"bridge_address"`
	MTU             int    `json:"mtu"`
	Keepalive       int    `json:"keepalive"`

	MinClientVersion         string `json:"min_client_version,omitempty"`
	RecommendedClientVersion string `json:"recommended_client_version,omitempty"`
}

// Device is one machine-Network enrolment. The machine holds one per Network.
type Device struct {
	NetworkID    string    `json:"network_id"`
	NetworkName  string    `json:"network_name"`
	DeviceID     string    `json:"device_id"`
	PrivateKey   string    `json:"private_key"`
	PublicKey    string    `json:"public_key"`
	RefreshToken string    `json:"refresh_token"`
	Revoked      bool      `json:"revoked,omitempty"`
	Mode         plan.Mode `json:"mode,omitempty"`
	Routes       []string  `json:"routes,omitempty"` // extra CIDRs through the LAN in Subnet mode
	Profile      Profile   `json:"profile"`
}

// Store persists Devices under a root-only directory.
type Store struct{ dir string }

var validID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Open creates dir (and its devices subdirectory) as 0700, tightening it if it already exists looser.
func Open(dir string) (*Store, error) {
	for _, d := range []string{dir, filepath.Join(dir, "devices")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return nil, err
		}
	}
	return &Store{dir: dir}, nil
}

// MachineID returns this install's stable id, creating it on first use.
func (s *Store) MachineID() (string, error) {
	p := filepath.Join(s.dir, "machine-id")
	if b, err := os.ReadFile(p); err == nil && validID.Match(bytes.TrimSpace(b)) {
		return string(bytes.TrimSpace(b)), nil
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(id+"\n"), 0o600); err != nil {
		return "", err
	}
	return id, os.Rename(tmp, p)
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
	b, _ := json.Marshal(d)
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Get returns the Device for a Network.
func (s *Store) Get(networkID string) (Device, bool, error) {
	p, err := s.path(networkID)
	if err != nil {
		return Device{}, false, nil
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, err
	}
	var d Device
	return d, true, json.Unmarshal(b, &d)
}

// List returns all Devices ordered by network name.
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
	slices.SortFunc(out, func(a, b Device) int { return strings.Compare(a.NetworkName+a.NetworkID, b.NetworkName+b.NetworkID) })
	return out, nil
}

// Delete removes the Device; absent is not an error.
func (s *Store) Delete(networkID string) error {
	p, err := s.path(networkID)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
