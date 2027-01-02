package daemon_test

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/state"
)

func (e *env) device() state.Device {
	e.t.Helper()
	devs, err := e.store().List()
	if err != nil || len(devs) != 1 {
		e.t.Fatalf("devices %v, %v", devs, err)
	}
	return devs[0]
}

// bridgeKey is the key a Bridge holding the private ML-KEM key would derive from what Admin relays.
func (e *env) bridgeKey(d state.Device) psk.Key {
	e.t.Helper()
	dev, _ := state.ParseKey(d.PublicKey)
	br, _ := state.ParseKey(d.Profile.BridgePublicKey)
	e.admin.Lock()
	priv, ct := e.admin.BridgeKEMPrivate, e.admin.PSKCiphertext
	e.admin.Unlock()
	k, err := psk.Decapsulate(priv, ct, psk.Peers{Device: dev, Bridge: br})
	if err != nil {
		e.t.Fatal(err)
	}
	return k
}

func (e *env) agePSK(by time.Duration) {
	e.t.Helper()
	d := e.device()
	d.PSK.Created = d.PSK.Created.Add(-by)
	if err := e.store().Save(d); err != nil {
		e.t.Fatal(err)
	}
}

func TestLoginMakesAKeyTheBridgeDerivesToo(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	d := e.device()
	if d.KEMPrivate == "" || len(e.admin.Calls().KEMKeys) != 1 || e.admin.Calls().KEMKeys[0] != d.KEMPublic {
		t.Fatalf("ML-KEM key not registered: %v", e.admin.Calls().KEMKeys)
	}
	if d.PSK == nil || d.PSK.Current != e.bridgeKey(d).String() {
		t.Fatalf("Client and Bridge disagree: %+v", d.PSK)
	}
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if got := e.os.specs[0].Conn.PSK.String(); got != d.PSK.Current {
		t.Fatalf("tunnel used %s", got)
	}
}

func TestKeyIsRotatedAfterThirtyDaysKeepingTheOldOneAsFallback(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	first := e.device().PSK
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	_ = e.client.Down(context.Background())
	e.agePSK(29 * 24 * time.Hour)
	if _, err := e.client.Up(context.Background(), "Home"); err != nil || len(e.admin.Calls().PSKSubmissions) != 1 {
		t.Fatalf("29 days: %v %d", err, len(e.admin.Calls().PSKSubmissions))
	}
	_ = e.client.Down(context.Background())
	e.agePSK(2 * 24 * time.Hour)
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	d := e.device()
	if len(e.admin.Calls().PSKSubmissions) != 2 || d.PSK.Previous != first.Current || d.PSK.Current == first.Current || d.PSK.Current != e.bridgeKey(d).String() {
		t.Fatalf("rotation: %d submissions, %+v", len(e.admin.Calls().PSKSubmissions), d.PSK)
	}
	if got := e.os.specs[len(e.os.specs)-1].Conn.PSK.String(); got != d.PSK.Current {
		t.Fatal("the tunnel is not using the new key")
	}
}

func TestNewBridgeKeyMakesANewEncapsulationWithNoFallback(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	priv, pub, _ := psk.Generate()
	e.admin.Lock()
	e.admin.BridgeKEM, e.admin.BridgeKEMPrivate, e.admin.PSKCiphertext = pub, priv, ""
	e.admin.Unlock()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if d := e.device(); d.PSK.BridgeKEMKey != pub || d.PSK.Previous != "" || len(e.admin.Calls().PSKSubmissions) != 2 {
		t.Fatalf("%+v", d.PSK)
	}
}

func TestFailedSubmissionKeepsTheKeyInUse(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	before := e.device().PSK
	e.agePSK(31 * 24 * time.Hour)
	e.admin.Lock()
	e.admin.FailPSK = 1
	e.admin.Unlock()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatalf("an old key still connects: %v", err)
	}
	if got := e.os.specs[0].Conn.PSK.String(); got != before.Current {
		t.Fatal("changed key without Admin having the ciphertext")
	}
}

func TestNoHandshakeWithTheNewKeyFallsBackOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	first := e.device().PSK
	e.agePSK(31 * 24 * time.Hour)
	e.os.failOnce = fmt.Errorf("bridge slow: %w", daemon.ErrNoHandshake)
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	d := e.device()
	if len(e.os.specs) != 2 || e.os.specs[0].Conn.PSK.String() == first.Current || e.os.specs[1].Conn.PSK.String() != first.Current {
		t.Fatalf("specs %d, keys %v", len(e.os.specs), e.os.specs)
	}
	if d.PSK.FellBackAt.IsZero() || d.PSK.Active() != first.Current {
		t.Fatalf("%+v", d.PSK)
	}
}

func TestNoHandshakeWithoutAFallbackKeyJustFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.os.failOnce = fmt.Errorf("x: %w", daemon.ErrNoHandshake)
	if _, err := e.client.Up(context.Background(), "Home"); err == nil || len(e.os.specs) != 1 {
		t.Fatalf("err %v, connects %d", err, len(e.os.specs))
	}
}

func TestANewBridgeWireGuardKeyMakesANewEncapsulationWithNoFallback(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.Lock()
	e.admin.BridgeKey = "AwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	e.admin.Unlock()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	d := e.device()
	if len(e.admin.Calls().PSKSubmissions) != 2 || d.PSK.Previous != "" || d.PSK.Current != e.bridgeKey(d).String() {
		t.Fatalf("%d submissions, %+v", len(e.admin.Calls().PSKSubmissions), d.PSK)
	}
}

func TestFallingBackKeepsTheBridgesNameOnDisk(t *testing.T) {
	t.Parallel()
	const name = "bridge.example.com:51820"
	e := newEnv(t, nil)
	e.d.SetSystemLookup(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	})
	e.admin.Lock()
	e.admin.Endpoint = name
	e.admin.Unlock()
	e.login()
	e.agePSK(31 * 24 * time.Hour)
	e.os.failOnce = fmt.Errorf("bridge slow: %w", daemon.ErrNoHandshake)
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if d := e.device(); d.PSK.FellBackAt.IsZero() || d.Profile.Endpoint != name {
		t.Fatalf("endpoint %q, %+v", d.Profile.Endpoint, d.PSK)
	}
	if got := e.os.specs[1].Conn.Endpoint.String(); got != "203.0.113.9:51820" {
		t.Fatalf("connected to %s", got)
	}
}
