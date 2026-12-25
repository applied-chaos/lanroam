package daemon_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
)

const oldLAN, newLAN = "192.168.1.0/24", "192.168.7.0/24"

func lanEnv(t *testing.T, lease string, reported []string, mod func(*daemon.Config)) *env {
	t.Helper()
	e := newEnv(t, mod)
	e.os.subnet = netip.MustParsePrefix(lease)
	e.admin.LANPrefixes = reported
	e.login()
	return e
}

func (e *env) connects() int { e.os.mu.Lock(); defer e.os.mu.Unlock(); return e.os.connects }

func TestUpRefusesALeaseOutsideTheReportedSubnets(t *testing.T) {
	t.Parallel()
	e := lanEnv(t, newLAN, []string{oldLAN}, nil)
	_, err := e.client.Up(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), newLAN) || !strings.Contains(err.Error(), oldLAN) {
		t.Fatalf("err %v", err)
	}
	if n := e.connects(); n != 1 {
		t.Errorf("%d connects", n)
	}
	if u := e.os.Undone(); len(u) != 1 {
		t.Errorf("undone %v", u)
	}
}

func TestUpAcceptsALeaseWhenTheSubnetsAreNotKnown(t *testing.T) {
	t.Parallel()
	for name, reported := range map[string][]string{"not sent": nil, "none yet": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := lanEnv(t, newLAN, reported, nil)
			if _, err := e.client.Up(context.Background(), ""); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUpReadsTheProfileAgainBeforeRefusingALease(t *testing.T) {
	t.Parallel()
	e := lanEnv(t, newLAN, []string{oldLAN}, nil)
	e.os.onConnect = func() { e.admin.SetLANPrefixes(newLAN) }
	if _, err := e.client.Up(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if n := e.connects(); n != 2 {
		t.Errorf("%d connects", n)
	}
	devs, _ := e.store().List()
	if got := devs[0].Profile.LANIPv4Prefixes; len(got) != 1 || got[0].String() != newLAN {
		t.Errorf("cached %v", got)
	}
	// The second Profile read rotated the token: a later call with the older one would revoke the Device.
	if _, err := e.client.SetMode(context.Background(), "Home", "subnet"); err != nil {
		t.Fatal(err)
	}
}

func TestUpKeepsTheRefusalWhenAdminCannotBeReached(t *testing.T) {
	t.Parallel()
	e := lanEnv(t, newLAN, []string{oldLAN}, nil)
	e.os.onConnect = func() { e.admin.Close() }
	_, err := e.client.Up(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), newLAN) {
		t.Fatalf("err %v", err)
	}
	if n := e.connects(); n != 1 {
		t.Errorf("%d connects", n)
	}
}

func TestReconnectAfterARenumberReadsTheProfileAgain(t *testing.T) {
	t.Parallel()
	e := lanEnv(t, oldLAN, []string{oldLAN}, func(c *daemon.Config) { c.HealthInterval = 5 * time.Millisecond })
	if _, err := e.client.Up(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	e.admin.SetLANPrefixes(newLAN)
	e.os.mu.Lock()
	e.os.subnet, e.os.health = netip.MustParsePrefix(newLAN), "lost"
	e.os.mu.Unlock()
	e.waitStatus("reconnected", func(n ipc.NetworkInfo) bool { return n.Connected && e.connects() == 3 })
}
