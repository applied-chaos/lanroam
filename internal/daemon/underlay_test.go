package daemon_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
)

func underlay(iface, gateway, source string) daemon.Underlay {
	return daemon.Underlay{Interface: iface, Gateway: netip.MustParseAddr(gateway), Source: netip.MustParseAddr(source)}
}

var (
	homeWiFi = underlay("en0", "192.168.1.1", "192.168.1.23")
	hotspot  = underlay("en0", "172.20.10.1", "172.20.10.4")
	offline  daemon.Underlay
)

// underlayEnv's send is unbuffered: with no rebuild in flight, once it returns the previous change has been checked.
func underlayEnv(t *testing.T) (*env, func(daemon.Underlay)) {
	t.Helper()
	changes := make(chan daemon.Underlay)
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval, c.RetryBase = time.Hour, time.Hour
		c.Watch = func(context.Context) <-chan daemon.Underlay { return changes }
	})
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	send := func(u daemon.Underlay) {
		t.Helper()
		select {
		case changes <- u:
		case <-time.After(3 * time.Second):
			t.Fatalf("nothing took %+v", u)
		}
	}
	send(homeWiFi)
	return e, send
}

func TestOnlyANewUnderlayEndsTheBackoff(t *testing.T) {
	t.Parallel()
	for name, back := range map[string]daemon.Underlay{"another network": hotspot, "the same network after a gap": homeWiFi} {
		t.Run(name, func(t *testing.T) {
			e, send := underlayEnv(t)
			e.setHealth(daemon.SessionLost, errors.New("no route"))
			send(homeWiFi)
			e.waitStatus("backing off", func(n ipc.NetworkInfo) bool { return n.LastError != "" && n.NextAttempt != "" })
			for _, u := range []daemon.Underlay{homeWiFi, homeWiFi, offline, offline} {
				send(u)
			}
			if n := e.connectCount(); n != 2 {
				t.Fatalf("connects = %d without a new network", n)
			}
			e.setHealth(daemon.SessionConnected, nil)
			send(back)
			e.waitStatus("reconnected", func(n ipc.NetworkInfo) bool { return n.Connected && e.connectCount() == 3 })
		})
	}
}

func TestSessionLostAgainStraightAwayDoesNotLoop(t *testing.T) {
	t.Parallel()
	e, send := underlayEnv(t)
	e.os.mu.Lock()
	e.os.stayLost = true
	e.os.mu.Unlock()
	e.setHealth(daemon.SessionLost, nil)
	send(homeWiFi)
	e.waitStatus("rebuilt", func(n ipc.NetworkInfo) bool { return n.ConnectPhase == "" && e.connectCount() == 2 })
	for range 4 { // as the rebuild's own interfaces and routes would signal
		send(homeWiFi)
	}
	if n := e.connectCount(); n != 2 {
		t.Fatalf("connects = %d, want one rebuild until the next HealthInterval", n)
	}
	send(hotspot)
	e.waitStatus("rebuilt on a new network", func(ipc.NetworkInfo) bool { return e.connectCount() == 3 })
}

func TestNewUnderlayRestartsAnAttemptInFlight(t *testing.T) {
	t.Parallel()
	e, send := underlayEnv(t)
	e.agePSK(31 * 24 * time.Hour)
	if _, err := e.client.Refresh(context.Background(), "Home"); err != nil { // rotates the key, keeping a fallback
		t.Fatal(err)
	}
	gate := make(chan struct{})
	defer close(gate) // a failure must not leave the attempt, and so the cleanup, hanging
	e.os.mu.Lock()
	e.os.gate = gate
	e.os.mu.Unlock()
	e.setHealth(daemon.SessionLost, nil)
	send(homeWiFi)
	e.waitStatus("connecting", func(n ipc.NetworkInfo) bool { return n.ConnectPhase == "waiting for the WireGuard handshake" })
	send(homeWiFi)
	send(offline)
	if n := e.connectCount(); n != 2 {
		t.Fatalf("connects = %d, restarted without a new network", n)
	}
	e.os.mu.Lock()
	e.os.gate = nil
	e.os.mu.Unlock()
	send(hotspot)
	e.waitStatus("reconnected", func(n ipc.NetworkInfo) bool { return n.Connected && e.connectCount() == 3 })
	if p := e.device().PSK; !p.CanFallBack() || !p.FellBackAt.IsZero() {
		t.Fatalf("a cancelled attempt gave up on the new preshared key: %+v", p)
	}
	if got := e.os.Undone(); !slices.Equal(got, []string{"iface", "iface"}) {
		t.Fatalf("undone %v", got)
	}
}

func TestDebounce(t *testing.T) {
	t.Parallel()
	type got struct {
		at time.Duration
		u  string
	}
	for name, tc := range map[string]struct {
		gaps []time.Duration
		want []got
	}{
		"a burst becomes one, a second after it ends": {[]time.Duration{5 * time.Second, 300 * time.Millisecond, 300 * time.Millisecond}, []got{{0, "0"}, {6600 * time.Millisecond, "3"}}},
		"constant changes are reported after three":   {slices.Repeat([]time.Duration{700 * time.Millisecond}, 6), []got{{0, "0"}, {3700 * time.Millisecond, "5"}, {5200 * time.Millisecond, "6"}}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Now()
				var n atomic.Int32
				raw := make(chan struct{})
				out := daemon.Debounce(ctx, raw, func() daemon.Underlay { return daemon.Underlay{Interface: fmt.Sprint(n.Load())} })
				go func() {
					for _, gap := range tc.gaps {
						time.Sleep(gap)
						n.Add(1)
						raw <- struct{}{}
					}
				}()
				var seen []got
				for range tc.want {
					u := <-out
					seen = append(seen, got{time.Since(start), u.Interface})
				}
				if !slices.Equal(seen, tc.want) {
					t.Fatalf("got %v, want %v", seen, tc.want)
				}
				time.Sleep(time.Minute)
				if len(out) != 0 {
					t.Fatal("reported a change without a signal")
				}
			})
		})
	}
	t.Run("a slow reader gets the latest", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw, n := make(chan struct{}), 0
			out := daemon.Debounce(t.Context(), raw, func() daemon.Underlay { n++; return daemon.Underlay{Interface: fmt.Sprint(n)} })
			for range 3 {
				raw <- struct{}{}
				time.Sleep(2 * time.Second)
			}
			if u := <-out; u.Interface != "4" {
				t.Fatalf("got %q", u.Interface)
			}
			close(raw)
		})
	})
	t.Run("a change still settling is reported when the signals end", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw, n := make(chan struct{}), 0
			out := daemon.Debounce(t.Context(), raw, func() daemon.Underlay { n++; return daemon.Underlay{Interface: fmt.Sprint(n)} })
			<-out
			raw <- struct{}{}
			close(raw)
			synctest.Wait()
			if len(out) != 1 {
				t.Fatal("the last change was dropped")
			}
			if u := <-out; u.Interface != "2" {
				t.Fatalf("got %q", u.Interface)
			}
		})
	})
}

func TestAClosedWatchIsIgnored(t *testing.T) {
	t.Parallel()
	changes := make(chan daemon.Underlay)
	e := newEnv(t, func(c *daemon.Config) {
		c.HealthInterval = time.Hour
		c.Watch = func(context.Context) <-chan daemon.Underlay { return changes }
	})
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	open := make(chan struct{})
	close(open)
	e.os.mu.Lock()
	e.os.healthGate = open // counts the checks
	e.os.mu.Unlock()
	close(changes)
	for range 50 {
		if _, err := e.client.Refresh(context.Background(), "Home"); err != nil {
			t.Fatal(err)
		}
	}
	e.os.mu.Lock()
	defer e.os.mu.Unlock()
	if e.os.healthWaiting > 1 {
		t.Fatalf("%d checks after the watch closed", e.os.healthWaiting)
	}
}

func TestDebounceReportsOnceWhenChangesCannotBeWatched(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := 0
		out := daemon.Debounce(t.Context(), nil, func() daemon.Underlay { n++; return daemon.Underlay{Interface: "en0"} })
		if u := <-out; u.Interface != "en0" {
			t.Fatalf("got %+v", u)
		}
		select {
		case u := <-out:
			t.Fatalf("reported %+v without a change", u)
		case <-time.After(time.Minute):
		}
		if n != 1 {
			t.Fatalf("read the network %d times", n)
		}
	})
}
