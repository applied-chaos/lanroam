package daemon_test

import (
	"context"
	"errors"
	"testing"
	"time"
)

func (e *env) waitConnected(want bool) {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ns, err := e.client.Networks(context.Background())
		if err == nil && len(ns) == 1 && ns[0].Connected == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.t.Fatalf("Connected never became %v", want)
}

func (e *env) connectCount() int {
	e.os.mu.Lock()
	defer e.os.mu.Unlock()
	return e.os.connects
}

func TestRestartReconnectsTheLastNetwork(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.start(nil)
	e.waitConnected(true)
	if n := e.connectCount(); n != 2 {
		t.Fatalf("connects = %d", n)
	}
}

func TestExplicitDownAndLogoutAreNotRestored(t *testing.T) {
	t.Parallel()
	for name, stop := range map[string]func(*env){
		"down":   func(e *env) { _ = e.client.Down(context.Background()) },
		"logout": func(e *env) { _ = e.client.Logout(context.Background(), "Home") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.login()
			if _, err := e.client.Up(context.Background(), "Home"); err != nil {
				t.Fatal(err)
			}
			stop(e)
			e.start(nil)
			time.Sleep(100 * time.Millisecond)
			if n := e.connectCount(); n != 1 {
				t.Fatalf("reconnected after %s: connects = %d", name, n)
			}
		})
	}
}

func TestRestoreShowsReconnectingUntilItSucceeds(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.os.mu.Lock()
	e.os.connErr = errors.New("no route")
	e.os.mu.Unlock()
	e.start(nil)
	deadline := time.Now().Add(5 * time.Second)
	for {
		ns, _ := e.client.Networks(context.Background())
		if len(ns) == 1 && ns[0].Reconnecting && !ns[0].Connected {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never reconnecting: %+v", ns)
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.os.mu.Lock()
	e.os.connErr = nil
	e.os.mu.Unlock()
}
