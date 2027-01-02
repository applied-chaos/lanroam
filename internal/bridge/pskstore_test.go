package bridge_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/psk"
)

type pskRig struct {
	t      *testing.T
	dir    string
	kem    string
	kemPub string
	bridge wgtypes.Key
	dev    wgtypes.Key
}

func newPSKRig(t *testing.T) *pskRig {
	t.Helper()
	kem, kemPub, err := psk.Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := wgtypes.GeneratePrivateKey()
	d, _ := wgtypes.GeneratePrivateKey()
	return &pskRig{t: t, dir: t.TempDir(), kem: kem, kemPub: kemPub, bridge: b.PublicKey(), dev: d.PublicKey()}
}

func (r *pskRig) open() *bridge.PSKStore {
	r.t.Helper()
	s, err := bridge.OpenPSKStore(r.dir, r.kem, r.bridge)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

// encapsulate is what the Client does: a ciphertext and the key it derives.
func (r *pskRig) encapsulate() (string, wgtypes.Key) {
	r.t.Helper()
	ct, k, err := psk.Encapsulate(r.kemPub, psk.Peers{Device: r.dev, Bridge: r.bridge})
	if err != nil {
		r.t.Fatal(err)
	}
	return ct, wgtypes.Key(k)
}

func (r *pskRig) desired(ct string) bridge.Desired {
	return bridge.Desired{Subnet: netip.MustParsePrefix("100.96.0.0/16"), MTU: 1420, Keepalive: 25,
		Peers: []bridge.Peer{{Key: r.dev, Address: netip.MustParseAddr("100.96.0.2"), Ciphertext: ct}}}
}

func TestResolveLeavesOutAPeerWithAnUnusableCiphertext(t *testing.T) {
	r := newPSKRig(t)
	d, err := r.open().Resolve(r.desired("AAAA"))
	if err != nil || len(d.Peers) != 0 {
		t.Fatalf("peers %+v, %v", d.Peers, err)
	}
}

func TestKeysSurviveARestart(t *testing.T) {
	r := newPSKRig(t)
	ct1, k1 := r.encapsulate()
	s := r.open()
	if _, err := s.Resolve(r.desired(ct1)); err != nil {
		t.Fatal(err)
	}
	ct2, k2 := r.encapsulate()
	if _, err := s.Resolve(r.desired(ct2)); err != nil {
		t.Fatal(err)
	}

	// restarted: the same ciphertext still yields the new key, and the old one is still the fallback
	s = r.open()
	d, _ := s.Resolve(r.desired(ct2))
	if d.Peers[0].PSK != k2 {
		t.Fatal("restart lost the current key")
	}
	s.Grace = 0
	if swapped, err := s.Tick(nil); err != nil || !swapped {
		t.Fatalf("tick: %v %v", swapped, err)
	}
	if d, _ = s.Resolve(r.desired(ct2)); d.Peers[0].PSK != k1 {
		t.Fatal("restart lost the previous key")
	}
}

func TestUnusedNewKeyFallsBackOnceAndUsedNewKeyDropsTheOld(t *testing.T) {
	r := newPSKRig(t)
	ct1, k1 := r.encapsulate()
	ct2, k2 := r.encapsulate()

	s := r.open()
	if _, err := s.Resolve(r.desired(ct1)); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Resolve(r.desired(ct2)); d.Peers[0].PSK != k2 {
		t.Fatal("a new ciphertext must apply the new key")
	}
	// within the grace period nothing changes
	if swapped, _ := s.Tick(nil); swapped {
		t.Fatal("fell back too early")
	}
	s.Grace = 0
	time.Sleep(time.Millisecond)
	if swapped, _ := s.Tick(nil); !swapped {
		t.Fatal("no fallback after the grace period with no handshake")
	}
	d, _ := s.Resolve(r.desired(ct2))
	if d.Peers[0].PSK != k1 {
		t.Fatal("did not fall back to the previous key")
	}
	if swapped, _ := s.Tick(nil); swapped {
		t.Fatal("fell back twice")
	}

	// a handshake after the rotation settles it on the new key
	r2 := newPSKRig(t)
	a, _ := r2.encapsulate()
	b, kb := r2.encapsulate()
	s = r2.open()
	_, _ = s.Resolve(r2.desired(a))
	_, _ = s.Resolve(r2.desired(b))
	s.Grace = 0
	if swapped, _ := s.Tick(map[wgtypes.Key]time.Time{r2.dev: time.Now().Add(time.Second)}); swapped {
		t.Fatal("fell back although the new key was used")
	}
	if d, _ = s.Resolve(r2.desired(b)); d.Peers[0].PSK != kb {
		t.Fatal("a used new key must stay")
	}
	if swapped, _ := s.Tick(nil); swapped {
		t.Fatal("the old key should be gone once the new one is used")
	}
}

func TestKEMKeyIsCreatedOnceAndKept(t *testing.T) {
	dir := t.TempDir()
	a, err := bridge.LoadOrCreateKEMKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bridge.LoadOrCreateKEMKey(dir)
	if err != nil || a != b {
		t.Fatalf("key changed: %v", err)
	}
	if _, err := psk.PublicKey(a); err != nil {
		t.Fatal(err)
	}
}

func TestCorruptSavedKeyIsRederivedNotZero(t *testing.T) {
	r := newPSKRig(t)
	ct, want := r.encapsulate()
	bad := `{"` + r.dev.String() + `":{"ciphertext":"` + ct + `","current":"not-a-key","since":"2024-01-01T00:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(r.dir, "psk-state.json"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := r.open().Resolve(r.desired(ct))
	if err != nil || len(d.Peers) != 1 || d.Peers[0].PSK != want {
		t.Fatalf("resolved %+v, %v; want key %v", d.Peers, err, want)
	}
}

func TestPeekDerivesTheKeyWithoutSaving(t *testing.T) {
	r := newPSKRig(t)
	ct, want := r.encapsulate()
	s := r.open()
	if d := s.Peek(r.desired(ct)); len(d.Peers) != 1 || d.Peers[0].PSK != want {
		t.Fatalf("peeked %+v; want key %v", d.Peers, want)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "psk-state.json")); !os.IsNotExist(err) {
		t.Fatalf("peek saved the keys: %v", err)
	}
	ct2, _ := r.encapsulate()
	if _, err := s.Resolve(r.desired(ct)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(r.dir, "psk-state.json"))
	s.Peek(r.desired(ct2))
	if d, _ := s.Resolve(r.desired(ct)); d.Peers[0].PSK != want {
		t.Fatal("peek rotated the key")
	}
	if after, _ := os.ReadFile(filepath.Join(r.dir, "psk-state.json")); string(after) != string(before) {
		t.Fatal("peek changed the saved keys")
	}
}

type countingKernel struct {
	bridge.Kernel
	reads int
}

func (k *countingKernel) Current() (bridge.Current, error) {
	k.reads++
	return k.Kernel.Current()
}

func TestTickReadsTheKernelOnlyWhileARotationIsPending(t *testing.T) {
	r := newPSKRig(t)
	s := r.open()
	k := &countingKernel{Kernel: bridge.NewFake()}
	tick := func() {
		t.Helper()
		if swapped, err := s.TickKernel(k); err != nil || swapped {
			t.Fatalf("swapped %t, err %v", swapped, err)
		}
	}
	resolve := func() {
		t.Helper()
		ct, _ := r.encapsulate()
		if _, err := s.Resolve(r.desired(ct)); err != nil {
			t.Fatal(err)
		}
	}
	tick()
	resolve()
	tick()
	if k.reads != 0 {
		t.Fatalf("read the kernel %d times with no rotation pending", k.reads)
	}
	resolve()
	tick()
	if k.reads != 1 {
		t.Fatalf("read the kernel %d times with a rotation pending, want 1", k.reads)
	}
}
