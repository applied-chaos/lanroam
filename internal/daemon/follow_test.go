package daemon_test

import (
	"context"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

// followingEnv has polling out of reach, so only the stream can bring a change.
func followingEnv(t *testing.T) *env { return followingEnvWith(t, func(*daemon.Config) {}) }

func followingEnvWith(t *testing.T, mod func(*daemon.Config)) *env {
	e := newEnv(t, func(c *daemon.Config) {
		c.Follow, c.FollowRetry = true, 5*time.Millisecond
		c.Sleep = func(ctx context.Context, _ time.Duration) error { time.Sleep(5 * time.Millisecond); return ctx.Err() }
		c.ProfileInterval = time.Hour
		c.HealthInterval = 20 * time.Millisecond
		mod(c)
	})
	e.login()
	e.eventually("the stream to open", func() bool { return e.admin.Streams() == 1 })
	return e
}

func TestARoutingChangeInAdminAppliesAtOnce(t *testing.T) {
	t.Parallel()
	for _, connected := range []bool{true, false} {
		t.Run(map[bool]string{true: "connected", false: "disconnected"}[connected], func(t *testing.T) {
			e := followingEnv(t)
			if connected {
				if _, err := e.client.Up(context.Background(), "Home"); err != nil {
					t.Fatal(err)
				}
			}
			before := e.connectCount()
			e.admin.Change(func() { e.admin.RouteMode = "subnet" })
			e.waitStatus("in Subnet mode", func(n ipc.NetworkInfo) bool { return n.Mode == plan.Subnet && n.Connected == connected })
			if connected {
				e.eventually("the tunnel to be rebuilt", func() bool { return e.connectCount() > before })
			}
		})
	}
}

func TestDisablingAndEnablingInAdminShowsAtOnce(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	e.admin.Change(func() { e.admin.Disabled = true })
	e.waitStatus("disabled", func(n ipc.NetworkInfo) bool { return n.Disabled && !n.Revoked })
	if _, err := e.client.Up(context.Background(), "Home"); err == nil {
		t.Fatal("connected a disabled Device")
	}
	e.admin.Change(func() { e.admin.Disabled = false })
	e.waitStatus("enabled again", func(n ipc.NetworkInfo) bool { return !n.Disabled && !n.Revoked })
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatalf("connect after enabling: %v", err)
	}
}

func TestLoggingOutEndsTheStream(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	if err := e.client.Logout(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.eventually("the stream to close", func() bool { return e.admin.Streams() == 0 })
}

func TestAFollowedNetworkLeavesAnotherNetworksKeyAlone(t *testing.T) {
	t.Parallel()
	e := followingEnv(t)
	home := e.device().PSK.Ciphertext
	e.admin.SwitchNetwork(testadmin.OtherNetworkID, "Office")
	e.login()
	e.admin.SwitchNetwork(testadmin.DefaultNetworkID, "Home")
	e.eventually("both streams", func() bool { return e.admin.Streams() == 2 })
	for _, name := range []string{testadmin.OtherNetworkID, testadmin.DefaultNetworkID} {
		if _, err := e.client.Refresh(context.Background(), name); err != nil {
			t.Fatal(err)
		}
	}
	r, ok, err := e.store().Get(testadmin.DefaultNetworkID)
	if err != nil || !ok || r.PSK.Ciphertext != home {
		t.Fatalf("Home's key was replaced: %v %v", ok, err)
	}
}
