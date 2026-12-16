package daemon_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/state"
)

const (
	newNet = "net_4w9r2kc8"
	newDev = "dev_h3m7q1za"
)

func (e *env) renameInAdmin() {
	e.admin.Lock()
	e.admin.NetworkID, e.admin.DeviceID = newNet, newDev
	e.admin.Unlock()
}

// only fails unless the store holds exactly one Device, under id, and returns it.
func (e *env) only(id string) state.Device {
	e.t.Helper()
	devs, err := e.store().List()
	if err != nil || len(devs) != 1 || devs[0].NetworkID != id {
		e.t.Fatalf("devices %+v %v", devs, err)
	}
	return devs[0]
}

func (e *env) seeds() []string {
	e.os.mu.Lock()
	defer e.os.mu.Unlock()
	var out []string
	for _, s := range e.os.specs {
		out = append(out, s.MACSeed)
	}
	return out
}

func TestUpRekeysToTheProfileIDsAndKeepsTheMACSeed(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	ctx := context.Background()
	if _, err := e.client.Up(ctx, "Home"); err != nil {
		t.Fatal(err)
	}
	if err := e.client.Down(ctx); err != nil {
		t.Fatal(err)
	}
	e.renameInAdmin()
	n, err := e.client.Up(ctx, "n1")
	if err != nil || n.NetworkID != newNet || n.DeviceID != newDev || !n.Connected {
		t.Fatalf("%+v %v", n, err)
	}
	d := e.only(newNet)
	if d.DeviceID != newDev || d.MACSeed != "dev-1" {
		t.Fatalf("%+v", d)
	}
	if last, _ := e.store().Last(); last != newNet {
		t.Fatalf("last %q", last)
	}
	for _, s := range e.seeds() {
		if s != "dev-1" {
			t.Fatalf("seeds %v", e.seeds())
		}
	}
	if len(e.d.Journal().PendingFor(newNet)) == 0 || len(e.d.Journal().PendingFor("n1")) != 0 {
		t.Fatalf("journal %+v", e.d.Journal().Pending())
	}

	e.start(nil)
	e.waitConnected(true)
	if _, err := e.client.Up(ctx, "NET_4W9R2KC8"); err != nil {
		t.Fatalf("matching the new ID: %v", err)
	}
	e.only(newNet)
}

func TestRestoreAfterRestartRekeysAndReconnectsUnderTheNewID(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.renameInAdmin()
	e.start(func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
	e.waitConnected(true)
	ns, _ := e.client.Networks(context.Background())
	if ns[0].NetworkID != newNet {
		t.Fatalf("%+v", ns)
	}
	e.only(newNet)
	e.os.mu.Lock()
	last := e.os.specs[len(e.os.specs)-1]
	e.os.mu.Unlock()
	if last.Network != newNet || last.MACSeed != "dev-1" {
		t.Fatalf("%+v", last)
	}
	for _, op := range e.d.Journal().Pending() {
		if op.Network != newNet {
			t.Fatalf("journal %+v", e.d.Journal().Pending())
		}
	}
}

func TestRekeyWhileConnectedRebuildsUnderTheNewID(t *testing.T) {
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval = 5 * time.Millisecond
		c.ProfileInterval = 20 * time.Millisecond
	})
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.renameInAdmin()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ns, _ := e.client.Networks(context.Background())
		if len(ns) == 1 && ns[0].NetworkID == newNet && ns[0].Connected {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never rekeyed and reconnected: %+v", ns)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, op := range e.d.Journal().Pending() {
		if op.Network != newNet {
			t.Fatalf("journal %+v", e.d.Journal().Pending())
		}
	}
	for _, s := range e.seeds() {
		if s != "dev-1" {
			t.Fatalf("seeds %v", e.seeds())
		}
	}
}

func TestCrashMidRekeyConvergesOnRestart(t *testing.T) {
	for name, oldKept := range map[string]bool{"old record still there": true, "old record gone": false} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.login()
			if _, err := e.client.Up(context.Background(), "Home"); err != nil {
				t.Fatal(err)
			}
			// the state a crash leaves after the new record is written and before the move finishes
			dir := filepath.Join(e.dir, "state", "devices")
			old, _, _ := e.store().Get("n1")
			moved := old
			moved.NetworkID, moved.PreviousNetworkID = newNet, "n1"
			b, _ := json.Marshal(moved)
			if err := os.WriteFile(filepath.Join(dir, newNet+".json"), b, 0o600); err != nil {
				t.Fatal(err)
			}
			if !oldKept {
				_ = os.Remove(filepath.Join(dir, "n1.json"))
			}
			e.renameInAdmin()
			e.start(nil)
			e.waitConnected(true)
			d := e.only(newNet)
			if d.PreviousNetworkID != "" || d.MACSeed != "dev-1" || d.RefreshToken == "" {
				t.Fatalf("%+v", d)
			}
			if last, _ := e.store().Last(); last != newNet {
				t.Fatalf("last %q", last)
			}
		})
	}
}

func TestRekeyNeverOverwritesAnotherDevice(t *testing.T) {
	e := newEnv(t, nil)
	e.login()
	secondDevice(e) // Admin's Profile now names n1 for both sign-ins
	if _, err := e.client.Up(context.Background(), "Office"); err != nil {
		t.Fatal(err)
	}
	devs, _ := e.store().List()
	if len(devs) != 2 || devs[0].NetworkID != "n1" || devs[1].NetworkID != "n2" {
		t.Fatalf("%+v", devs)
	}
}
