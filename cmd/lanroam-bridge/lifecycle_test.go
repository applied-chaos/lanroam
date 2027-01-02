package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/psk"
)

// stubParts replaces the daemon's packet sockets, and reports when each starts and stops.
func stubParts(t *testing.T) (guard, dhcp chan string) {
	t.Helper()
	guard, dhcp = make(chan string, 10), make(chan string, 10)
	oldGuard, oldDHCP := superviseLoopGuard, newDHCPWatcher
	t.Cleanup(func() { superviseLoopGuard, newDHCPWatcher = oldGuard, oldDHCP })
	superviseLoopGuard = func(_ *bridge.LoopGuard, ctx context.Context) error {
		guard <- "started"
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond) // long enough to be missed by a daemon that does not wait
		guard <- "stopped"
		return nil
	}
	newDHCPWatcher = func(string, *bridge.DHCPLedger) (dhcpWatcher, error) { return stubWatcher(dhcp), nil }
	return guard, dhcp
}

type stubWatcher chan string

func (w stubWatcher) Run(ctx context.Context) {
	w <- "started"
	<-ctx.Done()
	w <- "stopped"
}

func expect(t *testing.T, what string, got <-chan string, want string) {
	t.Helper()
	select {
	case s := <-got:
		if s != want {
			t.Fatalf("%s %s, want %s", what, s, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s never %s", what, want)
	}
}

func finished(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the daemon did not stop")
		return nil
	}
}

// statefulAdmin enrols any Bridge and answers polls with state; it has no WebSocket.
func statefulAdmin(t *testing.T, state func() any) string {
	t.Helper()
	reply := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/bridge/enrol", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusCreated, map[string]string{"credential": "lrb_secret"})
	})
	mux.HandleFunc("GET /api/v1/bridge/state", func(w http.ResponseWriter, _ *http.Request) { reply(w, http.StatusOK, state()) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func bridgeState() any {
	return map[string]any{"subnet": "10.200.0.0/24", "mtu": 1420, "keepalive": 25, "peers": []any{}}
}

func remoteState(t *testing.T) any {
	t.Helper()
	_, kem, err := psk.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"role": "remote_bridge", "subnet": "10.200.0.0/24", "address": "10.200.0.9", "mtu": 1420, "keepalive": 25, "vni": 1001,
		"peers": []any{}, "bridge": map[string]string{"public_key": deviceKey, "endpoint": "203.0.113.1:51820", "kem_public_key": kem}}
}

func saveState(t *testing.T, dir string, state any) {
	t.Helper()
	b, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(filepath.Join(dir, "desired-state.json"), b, 0o600),
		os.WriteFile(filepath.Join(dir, "credential"), []byte("lrb_secret\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
}

func TestStoppingTheDaemonStopsEveryPartAndSucceeds(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(file, []byte(`{"subnet":"10.200.0.0/24","mtu":1420,"keepalive":25,"peers":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]settings{
		"enrolled with Admin": {adminURL: statefulAdmin(t, bridgeState)},
		"local file":          {desiredFile: file},
	} {
		t.Run(name, func(t *testing.T) {
			guard, _ := stubParts(t)
			t.Setenv("LANROAM_JOIN_TOKEN", "jointok")
			s.dataDir, s.hostBridge, s.port = t.TempDir(), "br0", 51820
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- serve(ctx, bridge.NewFake(), s) }()
			expect(t, "loop guard", guard, "started")
			cancel()
			if err := finished(t, done); err != nil {
				t.Fatalf("stopping reported %v", err)
			}
			select {
			case s := <-guard:
				if s != "stopped" {
					t.Fatal(s)
				}
			default:
				t.Fatal("returned with the loop guard still running")
			}
		})
	}
}

func TestStoppingTheDaemonWhileItEnrolsSucceeds(t *testing.T) {
	stubParts(t)
	asked := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // the server only notices the caller leaving once the body is read
		asked <- "asked"
		<-r.Context().Done()
	}))
	defer srv.Close()
	t.Setenv("LANROAM_JOIN_TOKEN", "jointok")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, bridge.NewFake(), settings{dataDir: t.TempDir(), hostBridge: "br0", adminURL: srv.URL, port: 51820})
	}()
	expect(t, "Admin", asked, "asked")
	cancel()
	if err := finished(t, done); err != nil {
		t.Fatalf("stopping reported %v", err)
	}
}

func TestLoopGuardStartsOnlyOnceEnrolled(t *testing.T) {
	guard, _ := stubParts(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer srv.Close()
	t.Setenv("LANROAM_JOIN_TOKEN", "used")
	err := serve(t.Context(), bridge.NewFake(), settings{dataDir: t.TempDir(), hostBridge: "br0", adminURL: srv.URL, port: 51820})
	if !errors.Is(err, bridge.ErrTokenRejected) {
		t.Fatalf("err %v", err)
	}
	select {
	case s := <-guard:
		t.Fatalf("loop guard %s without a credential", s)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestALoopGuardFailureStopsTheDaemon(t *testing.T) {
	stubParts(t)
	broken := errors.New("no packet socket")
	superviseLoopGuard = func(*bridge.LoopGuard, context.Context) error { return broken }
	dir := t.TempDir()
	saveState(t, dir, bridgeState())
	err := serve(t.Context(), bridge.NewFake(), settings{dataDir: dir, hostBridge: "br0", adminURL: statefulAdmin(t, bridgeState), port: 51820})
	if !errors.Is(err, broken) {
		t.Fatalf("err %v", err)
	}
}

func TestOnlyARemoteBridgeWatchesForDHCPServers(t *testing.T) {
	for name, state := range map[string]any{"bridge": bridgeState(), "remote bridge": remoteState(t)} {
		t.Run(name, func(t *testing.T) {
			guard, dhcp := stubParts(t)
			dir := t.TempDir()
			saveState(t, dir, state)
			ctx, cancel := context.WithCancel(t.Context())
			k := bridge.NewFake()
			done := make(chan error, 1)
			go func() {
				done <- serve(ctx, k, settings{dataDir: dir, hostBridge: "br0", adminURL: statefulAdmin(t, func() any { return state }), port: 51820})
			}()
			expect(t, "loop guard", guard, "started")
			if name == "remote bridge" {
				expect(t, "DHCP watcher", dhcp, "started")
			}
			for cur, _ := k.Current(); !cur.Up; cur, _ = k.Current() {
				time.Sleep(time.Millisecond)
			}
			cancel()
			if err := finished(t, done); err != nil {
				t.Fatal(err)
			}
			if name == "remote bridge" {
				expect(t, "DHCP watcher", dhcp, "stopped")
			}
			select {
			case s := <-dhcp:
				t.Fatalf("DHCP watcher %s", s)
			default:
			}
		})
	}
}

func TestDHCPWatchFollowsTheRole(t *testing.T) {
	_, dhcp := stubParts(t)
	w := newDHCPWatch(t.Context(), "br0", &bridge.DHCPLedger{})
	w.setRole(bridge.RoleBridge)
	w.setRole(bridge.RoleRemoteBridge)
	expect(t, "DHCP watcher", dhcp, "started")
	w.setRole(bridge.RoleRemoteBridge)
	w.setRole(bridge.RoleBridge)
	expect(t, "DHCP watcher", dhcp, "stopped")
	w.setRole(bridge.RoleRemoteBridge)
	expect(t, "DHCP watcher", dhcp, "started")
}
