package daemon_test

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/testadmin"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// captureLog takes over the global logger, so its callers must not run in parallel.
func captureLog(t *testing.T) *logBuf {
	t.Helper()
	l := &logBuf{}
	log.SetOutput(l)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return l
}

func (e *env) networkIPs() [][2]string {
	e.admin.Lock()
	defer e.admin.Unlock()
	return append([][2]string(nil), e.admin.NetworkIPs...)
}

func (e *env) network() ipc.NetworkInfo {
	e.t.Helper()
	ns, err := e.client.Networks(context.Background())
	if err != nil || len(ns) != 1 {
		e.t.Fatalf("networks %v %v", ns, err)
	}
	return ns[0]
}

func TestStatusShowsTheLiveSessionWhileConnected(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	n := e.network()
	want := []ipc.ActiveRoute{{Dest: "192.168.160.0/22", Via: "feth100"}, {Dest: "0.0.0.0/1", Via: "192.168.160.1"}, {Dest: "2001:db8:5::/48", Pending: true}}
	if n.LANIPv4 != "192.168.161.50" || n.LANIPv6 != "2001:db8:1::57" || !slices.Equal(n.ActiveRoutes, want) {
		t.Fatalf("%+v", n)
	}
	if n.MACAddress != vxlan.MAC(testadmin.DefaultDeviceID).String() {
		t.Fatalf("mac %q", n.MACAddress)
	}
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := e.network(); n.LANIPv4 != "" || n.LANIPv6 != "" || n.MACAddress != "" || len(n.ActiveRoutes) != 0 {
		t.Fatalf("stale session data after down: %+v", n)
	}
}

func TestNetworkAddressesAreReportedOnConnectAndClearedOnDown(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	got := e.networkIPs()
	if last := got[len(got)-1]; last != [2]string{"192.168.161.50", "2001:db8:1::57"} {
		t.Fatalf("reports %v", got)
	}
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	got = e.networkIPs()
	if last := got[len(got)-1]; last != [2]string{} {
		t.Fatalf("not cleared: %v", got)
	}
}

func TestUnchangedNetworkAddressesAreNotReportedAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	before := len(e.networkIPs())
	time.Sleep(100 * time.Millisecond)
	if after := len(e.networkIPs()); after != before {
		t.Fatalf("reports grew from %d to %d with nothing changing", before, after)
	}
}

func TestRebuildLogsWhyTheSessionWasLost(t *testing.T) {
	logs := captureLog(t)
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.os.mu.Lock()
	e.os.health = daemon.SessionLost
	e.os.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "session lost (lease changed)") {
		if time.Now().After(deadline) {
			t.Fatalf("no reason logged:\n%s", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestFailedUpIsLogged(t *testing.T) {
	logs := captureLog(t)
	e := newEnv(t, nil)
	e.login()
	e.os.mu.Lock()
	e.os.connErr = errors.New("no WireGuard handshake")
	e.os.mu.Unlock()
	if _, err := e.client.Up(context.Background(), "Home"); err == nil {
		t.Fatal("up succeeded")
	}
	if out := logs.String(); !strings.Contains(out, "Home: up failed: no WireGuard handshake") {
		t.Fatalf("log:\n%s", out)
	}
}

func TestStatusShowsTheConnectPhaseWithoutWaitingForUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	gate := make(chan struct{})
	e.os.mu.Lock()
	e.os.gate = gate
	e.os.mu.Unlock()
	done := make(chan error, 1)
	go func() { _, err := e.client.Up(context.Background(), "Home"); done <- err }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		n := e.network()
		if n.ConnectPhase == "waiting for the WireGuard handshake" {
			if n.Connected {
				t.Fatalf("connected while connecting: %+v", n)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no phase shown: %+v", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := e.network(); n.ConnectPhase != "" || !n.Connected {
		t.Fatalf("%+v", n)
	}
}

func TestStatusShowsTheLastUpError(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.os.mu.Lock()
	e.os.connErr = errors.New("no WireGuard handshake with the Bridge within 10s")
	e.os.mu.Unlock()
	if _, err := e.client.Up(context.Background(), "Home"); err == nil {
		t.Fatal("up succeeded")
	}
	if n := e.network(); !strings.Contains(n.LastError, "no WireGuard handshake") || n.NextAttempt != "" || n.ConnectPhase != "" {
		t.Fatalf("%+v", n)
	}
	e.os.mu.Lock()
	e.os.connErr = nil
	e.os.mu.Unlock()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	if n := e.network(); n.LastError != "" {
		t.Fatalf("error kept after success: %+v", n)
	}
}

func TestStatusShowsWhyAReconnectFailedAndWhenItRetries(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.os.mu.Lock()
	e.os.connErr = errors.New("no WireGuard handshake with the Bridge within 10s")
	e.os.mu.Unlock()
	e.start(nil)
	deadline := time.Now().Add(2 * time.Second)
	for {
		n := e.network()
		if n.Reconnecting && strings.Contains(n.LastError, "no WireGuard handshake") && n.NextAttempt != "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("retry not shown: %+v", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTheBridgedMACIsReportedWhileConnectedAndClearedOnDown(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	macs := func() []string { e.admin.Lock(); defer e.admin.Unlock(); return append([]string(nil), e.admin.MACs...) }
	if got := macs(); got[len(got)-1] != vxlan.MAC(testadmin.DefaultDeviceID).String() {
		t.Fatalf("reports %v", got)
	}
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := macs(); got[len(got)-1] != "" {
		t.Fatalf("not cleared: %v", got)
	}
}

func TestStatusEmitsLiveLatencyWhileConnected(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
	e.login()
	rtt := 18400 * time.Microsecond
	e.os.mu.Lock()
	e.os.latency = &rtt
	e.os.mu.Unlock()

	n, err := e.client.Up(context.Background(), "Home")
	if err != nil {
		t.Fatal(err)
	}
	if n.LatencyMS == nil || *n.LatencyMS != 18 {
		t.Fatalf("latency on up: %+v", n.LatencyMS)
	}

	// Sub-millisecond latency still emits 0 (non-nil).
	zero := 200 * time.Microsecond
	e.os.mu.Lock()
	e.os.latency = &zero
	e.os.mu.Unlock()
	e.waitStatus("0ms latency", func(n ipc.NetworkInfo) bool { return n.LatencyMS != nil && *n.LatencyMS == 0 })

	// Missing probe clears latency_ms.
	e.os.mu.Lock()
	e.os.latency = nil
	e.os.mu.Unlock()
	e.waitStatus("cleared latency", func(n ipc.NetworkInfo) bool { return n.LatencyMS == nil })

	// Restoring probe and disconnecting clears latency_ms.
	e.os.mu.Lock()
	e.os.latency = &rtt
	e.os.mu.Unlock()
	e.waitStatus("restored latency", func(n ipc.NetworkInfo) bool { return n.LatencyMS != nil && *n.LatencyMS == 18 })
	if err := e.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := e.network(); n.LatencyMS != nil {
		t.Fatalf("stale latency after down: %v", *n.LatencyMS)
	}
}
