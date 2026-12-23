package daemon_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
)

func closedWithin(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	ne, timeout := err.(net.Error)
	return err != nil && (!timeout || !ne.Timeout())
}

// drainedWithin reads c to its end, which it must reach before d.
func drainedWithin(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := io.Copy(io.Discard, c)
	return err == nil
}

func TestUnauthorisedConnectionsAreClosedAndDoNotBlockOthers(t *testing.T) {
	t.Parallel()
	var allowed atomic.Bool
	e := newEnv(t, func(c *daemon.Config) {
		c.Allowed = func(daemon.Cred) bool { return allowed.Load() }
	})
	var conns []net.Conn
	for range 40 {
		c, err := ipc.DialConn(context.Background(), e.sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		conns = append(conns, c)
	}
	for i, c := range conns {
		if !drainedWithin(c, 3*time.Second) {
			t.Fatalf("idle unauthorised connection %d still open", i)
		}
	}
	allowed.Store(true)
	if _, err := e.client.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestIdleAuthorisedConnectionsTimeOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.IdleTimeout = 200 * time.Millisecond })
	c, err := ipc.DialConn(context.Background(), e.sock)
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
	t.Parallel()
	for name, mod := range map[string]func(*daemon.Config){
		"per uid": func(c *daemon.Config) { c.MaxConnsPerUID = 2 },
		"global":  func(c *daemon.Config) { c.MaxConns = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, mod)
			dial := func() net.Conn {
				c, err := ipc.DialConn(context.Background(), e.sock)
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
			var err error
			for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
				if _, err = e.client.Status(context.Background()); err == nil {
					return
				}
			}
			t.Fatalf("slot not released: %v", err)
		})
	}
}
