package daemon_test

import (
	"bufio"
	"context"
	"errors"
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
	var ne net.Error
	return err != nil && (!errors.As(err, &ne) || !ne.Timeout())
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
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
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
			// They are admitted in any order, so any one of them may be the one over the cap.
			var open []net.Conn
			for _, c := range []net.Conn{dial(), dial(), dial()} {
				if !closedWithin(c, 500*time.Millisecond) {
					open = append(open, c)
				}
			}
			if len(open) != 2 {
				t.Fatalf("%d of 3 connections kept with a cap of 2", len(open))
			}
			_ = open[0].Close()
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

func TestASlowGroupLookupHoldsUpOnlyItsOwnCaller(t *testing.T) {
	t.Parallel()
	slow, quick := daemon.Cred{UID: 1001, SID: "slow"}, daemon.Cred{UID: 1002, SID: "quick"}
	var caller atomic.Pointer[daemon.Cred]
	caller.Store(&slow)
	var looking, most atomic.Int32
	answer := make(chan struct{})
	e := newEnv(t, func(c *daemon.Config) {
		c.Cred = func(net.Conn) (daemon.Cred, error) { return *caller.Load(), nil }
		c.Allowed = func(c daemon.Cred) bool {
			if c.SID == slow.SID {
				n := looking.Add(1)
				defer looking.Add(-1)
				for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
				}
				<-answer
			}
			return true
		}
	})
	var conns []net.Conn
	for range 30 {
		c, err := ipc.DialConn(context.Background(), e.sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		conns = append(conns, c)
	}
	closed := 0
	for _, c := range conns {
		if closedWithin(c, 100*time.Millisecond) {
			closed++
		}
	}
	if n := most.Load(); n != 8 || closed != len(conns)-8 {
		t.Fatalf("%d lookups at once and %d connections closed", n, closed)
	}

	caller.Store(&quick)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := e.client.Status(ctx); err != nil {
		t.Fatalf("another caller was held up: %v", err)
	}

	close(answer)
	caller.Store(&slow)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		_, err := ipc.Dial(e.sock).Status(ctx)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("lookup slots not released: %v", err)
		}
	}
}
