//go:build unix

package daemon_test

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

func lowerFDLimit(t *testing.T, n uint64) {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	if old.Cur <= n {
		return
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: n, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old) })
}

func closedWithin(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	ne, timeout := err.(net.Error)
	return err != nil && (!timeout || !ne.Timeout())
}

func TestUnauthorisedConnectionsAreClosedAndDoNotBlockOthers(t *testing.T) {
	lowerFDLimit(t, 256)
	var allowed atomic.Bool
	e := newEnv(t, func(c *daemon.Config) {
		c.Allowed = func(daemon.Cred) bool { return allowed.Load() }
	})
	var conns []net.Conn
	for range 40 {
		c, err := net.Dial("unix", e.sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		conns = append(conns, c)
	}
	for i, c := range conns {
		if !closedWithin(c, 3*time.Second) {
			t.Fatalf("idle unauthorised connection %d still open", i)
		}
	}
	allowed.Store(true)
	if _, err := e.client.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestIdleAuthorisedConnectionsTimeOut(t *testing.T) {
	e := newEnv(t, func(c *daemon.Config) { c.IdleTimeout = 200 * time.Millisecond })
	c, err := net.Dial("unix", e.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("GET /v1/status HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil {
		t.Fatal(err)
	}
	if !closedWithin(c, 3*time.Second) {
		t.Fatal("idle connection stayed open")
	}
}

func TestConnectionsAreCapped(t *testing.T) {
	for name, mod := range map[string]func(*daemon.Config){
		"per uid": func(c *daemon.Config) { c.MaxConnsPerUID = 2 },
		"global":  func(c *daemon.Config) { c.MaxConns = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, mod)
			dial := func() net.Conn {
				c, err := net.Dial("unix", e.sock)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				return c
			}
			a, b, c := dial(), dial(), dial()
			if closedWithin(a, 300*time.Millisecond) || closedWithin(b, 300*time.Millisecond) {
				t.Fatal("connections under the cap were closed")
			}
			if !closedWithin(c, 3*time.Second) {
				t.Fatal("connection over the cap was kept")
			}
			_ = a.Close()
			time.Sleep(200 * time.Millisecond)
			if _, err := e.client.Status(context.Background()); err != nil {
				t.Fatalf("slot not released: %v", err)
			}
		})
	}
}
