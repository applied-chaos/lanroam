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
	"github.com/applied-chaos/lanroam/internal/testadmin"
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

func (e *env) mustOnlyDevice(id string) state.Device {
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
	t.Parallel()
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
	n, err := e.client.Up(ctx, testadmin.DefaultNetworkID)
	if err != nil || n.NetworkID != newNet || n.DeviceID != newDev || !n.Connected {
		t.Fatalf("%+v %v", n, err)
	}
	d := e.mustOnlyDevice(newNet)
	if d.DeviceID != newDev || d.MACSeed != testadmin.DefaultDeviceID {
		t.Fatalf("%+v", d)
	}
	if last, _ := e.store().Last(); last != newNet {
		t.Fatalf("last %q", last)
	}
	for _, s := range e.seeds() {
		if s != testadmin.DefaultDeviceID {
			t.Fatalf("seeds %v", e.seeds())
		}
	}
	if len(e.d.Journal().PendingFor(newNet)) == 0 || len(e.d.Journal().PendingFor(testadmin.DefaultNetworkID)) != 0 {
		t.Fatalf("journal %+v", e.d.Journal().Pending())
	}

	e.start(nil)
	e.waitConnected(true)
	if _, err := e.client.Up(ctx, "NET_4W9R2KC8"); err != nil {
		t.Fatalf("matching the new ID: %v", err)
	}
	e.mustOnlyDevice(newNet)
}

// A slow Admin lets the daemon connect from its cached Profile first, so connected alone is not enough.
func (e *env) waitRekeyed() {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ns, _ := e.client.Networks(context.Background())
		if len(ns) == 1 && ns[0].NetworkID == newNet && ns[0].Connected {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("never rekeyed and reconnected: %+v", ns)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRestoreAfterRestartRekeysAndReconnectsUnderTheNewID(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.renameInAdmin()
	e.start(func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
	e.waitRekeyed()
	e.mustOnlyDevice(newNet)
	e.os.mu.Lock()
	last := e.os.specs[len(e.os.specs)-1]
	e.os.mu.Unlock()
	if last.Network != newNet || last.MACSeed != testadmin.DefaultDeviceID {
		t.Fatalf("%+v", last)
	}
	for _, op := range e.d.Journal().Pending() {
		if op.Network != newNet {
			t.Fatalf("journal %+v", e.d.Journal().Pending())
		}
	}
}

func TestRekeyWhileConnectedRebuildsUnderTheNewID(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval = 5 * time.Millisecond
		c.ProfileInterval = 20 * time.Millisecond
	})
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.renameInAdmin()
	e.waitRekeyed()
	for _, op := range e.d.Journal().Pending() {
		if op.Network != newNet {
			t.Fatalf("journal %+v", e.d.Journal().Pending())
		}
	}
	for _, s := range e.seeds() {
		if s != testadmin.DefaultDeviceID {
			t.Fatalf("seeds %v", e.seeds())
		}
	}
}

func (e *env) leaveHalfFinishedRekey(oldKept bool) {
	e.t.Helper()
	dir := filepath.Join(e.dir, "state", "devices")
	moved, _, _ := e.store().Get(testadmin.DefaultNetworkID)
	moved.NetworkID, moved.PreviousNetworkID = newNet, testadmin.DefaultNetworkID
	b, _ := json.Marshal(moved)
	if err := os.WriteFile(filepath.Join(dir, newNet+".json"), b, 0o600); err != nil {
		e.t.Fatal(err)
	}
	if !oldKept {
		_ = os.Remove(filepath.Join(dir, testadmin.DefaultNetworkID+".json"))
	}
}

func TestCrashMidRekeyConvergesOnRestart(t *testing.T) {
	t.Parallel()
	for name, oldKept := range map[string]bool{"old record still there": true, "old record gone": false} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.login()
			if _, err := e.client.Up(context.Background(), "Home"); err != nil {
				t.Fatal(err)
			}
			e.leaveHalfFinishedRekey(oldKept)
			e.renameInAdmin()
			e.start(nil)
			e.waitConnected(true)
			d := e.mustOnlyDevice(newNet)
			if d.PreviousNetworkID != "" || d.MACSeed != testadmin.DefaultDeviceID || d.RefreshToken == "" {
				t.Fatalf("%+v", d)
			}
			if last, _ := e.store().Last(); last != newNet {
				t.Fatalf("last %q", last)
			}
		})
	}
}

func TestRekeyNeverOverwritesAnotherDevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	secondDevice(e)
	e.admin.SwitchNetwork(testadmin.DefaultNetworkID, "Home")
	if _, err := e.client.Up(context.Background(), "Office"); err != nil {
		t.Fatal(err)
	}
	devs, _ := e.store().List()
	if len(devs) != 2 || devs[0].NetworkID != testadmin.DefaultNetworkID || devs[1].NetworkID != testadmin.OtherNetworkID {
		t.Fatalf("%+v", devs)
	}
}

func TestRekeyAfterAFailedDisconnectStaysDisconnected(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = time.Hour })
	e.login()
	ctx := context.Background()
	if _, err := e.client.Up(ctx, "Home"); err != nil {
		t.Fatal(err)
	}
	setFail := func(fail bool) {
		e.os.mu.Lock()
		e.os.fail = fail
		e.os.mu.Unlock()
	}
	setFail(true)
	defer setFail(false)
	if err := e.client.Down(ctx); err == nil {
		t.Fatal("the disconnect did not fail")
	}
	e.renameInAdmin()
	n, err := e.client.Refresh(ctx, "Home")
	if err != nil || n.NetworkID != newNet || n.Connected || !n.Degraded {
		t.Fatalf("%+v %v", n, err)
	}
	setFail(false)
	if n, err = e.client.Up(ctx, "Home"); err != nil || !n.Connected {
		t.Fatalf("%+v %v", n, err)
	}
}
