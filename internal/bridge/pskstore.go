package bridge

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/psk"
)

const pskFile = "psk-state.json"

// DefaultPSKGrace is how long a new preshared key may go unused before the Bridge falls back to the previous one.
const DefaultPSKGrace = time.Minute

// pskEntry is one peer's preshared keys. WireGuard has one preshared key slot per peer, so the previous key is
// held here and swapped in when the new one is never used.
type pskEntry struct {
	Ciphertext string    `json:"ciphertext"`
	Current    string    `json:"current"`
	Previous   string    `json:"previous,omitempty"`
	Since      time.Time `json:"since"` // when Current was first applied
	FellBack   bool      `json:"fell_back,omitempty"`
}

func (e pskEntry) active() string {
	if e.FellBack {
		return e.Previous
	}
	return e.Current
}

func (e pskEntry) pending() bool { return e.Previous != "" && !e.FellBack }

func (e pskEntry) usable() bool {
	if _, err := psk.ParseKey(e.Current); err != nil {
		return false
	}
	_, err := psk.ParseKey(e.Previous)
	return e.Previous == "" || err == nil
}

// PSKStore derives each peer's preshared key from its ciphertext and keeps the current and previous key on disk,
// so a restart does not lose the fallback.
type PSKStore struct {
	dir    string
	kem    string // base64 ML-KEM private key
	bridge wgtypes.Key
	Grace  time.Duration
	now    func() time.Time

	mu         sync.Mutex
	peersDirty bool
	peers      map[wgtypes.Key]pskEntry
}

// OpenPSKStore loads the saved keys from dir; kem is the Bridge's ML-KEM private key and bridge its WireGuard public key.
func OpenPSKStore(dir, kem string, bridge wgtypes.Key) (*PSKStore, error) {
	s := &PSKStore{dir: dir, kem: kem, bridge: bridge, Grace: DefaultPSKGrace, now: time.Now, peers: map[wgtypes.Key]pskEntry{}}
	b, err := os.ReadFile(filepath.Join(dir, pskFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var raw map[string]pskEntry
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	for k, e := range raw {
		key, err := wgtypes.ParseKey(k)
		if err != nil || !e.usable() {
			continue // dropped, so the key is derived again from the ciphertext
		}
		s.peers[key] = e
	}
	return s, nil
}

// Resolve returns d with each peer's preshared key set. A new ciphertext rotates the peer's key and keeps the old
// one as the fallback. A peer whose ciphertext cannot be used is left out, so it cannot connect without a key.
func (s *PSKStore) Resolve(d Desired) (Desired, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, next, changed := s.resolveLocked(d)
	s.peers = next
	s.peersDirty = s.peersDirty || changed
	return d, s.saveLocked()
}

// Peek is Resolve without saving or rotating any key.
func (s *PSKStore) Peek(d Desired) Desired {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, _, _ = s.resolveLocked(d)
	return d
}

func (s *PSKStore) resolveLocked(d Desired) (Desired, map[wgtypes.Key]pskEntry, bool) {
	changed := false
	next := map[wgtypes.Key]pskEntry{}
	peers := make([]Peer, 0, len(d.Peers))
	for _, p := range d.Peers {
		e, ok := s.peers[p.Key]
		if !ok || e.Ciphertext != p.Ciphertext {
			k, err := psk.Decapsulate(s.kem, p.Ciphertext, psk.Peers{Device: p.Key, Bridge: s.bridge})
			if err != nil {
				slog.Warn("leaving out a peer with an unusable psk ciphertext", "peer", p.Key.String(), "err", err)
				continue
			}
			n := pskEntry{Ciphertext: p.Ciphertext, Current: k.String(), Since: s.now().UTC()}
			if ok {
				n.Previous = e.active()
			}
			e, changed = n, true
		}
		k, err := psk.ParseKey(e.active())
		if err != nil {
			slog.Warn("leaving out a peer with an unusable saved psk", "peer", p.Key.String())
			continue
		}
		next[p.Key] = e
		p.PSK = wgtypes.Key(k)
		peers = append(peers, p)
	}
	d.Peers = peers
	return d, next, changed || len(next) != len(s.peers)
}

// Tick settles each rotation from the last handshake of every peer. Once a handshake follows the new key, the old key
// is dropped; if none does within the grace period, the old key goes back in. It reports whether any key in use changed.
func (s *PSKStore) Tick(handshakes map[wgtypes.Key]time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed, swapped := false, false
	for k, e := range s.peers {
		if !e.pending() {
			continue
		}
		switch {
		case handshakes[k].After(e.Since):
			e.Previous, changed = "", true
		case s.now().Sub(e.Since) > s.Grace:
			e.FellBack, changed, swapped = true, true, true
			slog.Warn("no handshake with the new preshared key; using the previous one", "peer", k.String())
		default:
			continue
		}
		s.peers[k] = e
	}
	s.peersDirty = s.peersDirty || changed
	return swapped, s.saveLocked()
}

func (s *PSKStore) saveLocked() error {
	if !s.peersDirty {
		return nil
	}
	raw := make(map[string]pskEntry, len(s.peers))
	for k, e := range s.peers {
		raw[k.String()] = e
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(filepath.Join(s.dir, pskFile), b, 0o600); err != nil {
		return err
	}
	s.peersDirty = false
	return nil
}

// settling reports whether any peer's new key is still waiting for its first handshake.
func (s *PSKStore) settling() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.peers {
		if e.pending() {
			return true
		}
	}
	return false
}

// TickKernel is Tick with the handshakes read from k, which it leaves alone when no rotation is pending.
func (s *PSKStore) TickKernel(k Kernel) (bool, error) {
	if !s.settling() {
		return s.Tick(nil) // still saves what an earlier write could not
	}
	cur, err := k.Current()
	if err != nil {
		return false, err
	}
	hs := make(map[wgtypes.Key]time.Time, len(cur.Peers))
	for key, p := range cur.Peers {
		hs[key] = p.LastHandshake
	}
	return s.Tick(hs)
}
