package bridge_test

import (
	"os"
	"os/exec"
	"runtime"
	"testing"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const noSysAdminChild = "LANROAM_TEST_NO_SYS_ADMIN_CHILD"

// The Bridge container gets NET_ADMIN and NET_RAW only, so nothing may need SYS_ADMIN, as setns does.
func TestNetlinkWorksWithoutSysAdmin(t *testing.T) {
	if os.Getenv(noSysAdminChild) != "" {
		reconcileWithoutSysAdmin(t)
		return
	}
	_, ns := newNetns(t, "br0")
	cmd := exec.Command(os.Args[0], "-test.run=^TestNetlinkWorksWithoutSysAdmin$", "-test.v")
	cmd.Env = append(os.Environ(), noSysAdminChild+"=1")
	type result struct {
		out []byte
		err error
	}
	done := make(chan result)
	go func() {
		// Never unlocked: the thread's namespace and bounding set changed, so it must die with this goroutine.
		runtime.LockOSThread()
		if err := netns.Set(ns); err != nil {
			done <- result{err: err}
			return
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, unix.CAP_SYS_ADMIN, 0, 0, 0); err != nil {
			done <- result{err: err}
			return
		}
		out, err := cmd.CombinedOutput()
		done <- result{out, err}
	}()
	if r := <-done; r.err != nil {
		t.Fatalf("without CAP_SYS_ADMIN: %v\n%s", r.err, r.out)
	}
}

func reconcileWithoutSysAdmin(t *testing.T) {
	own, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	if err := netns.Set(own); err == nil {
		t.Fatal("setns succeeded, so CAP_SYS_ADMIN was not dropped")
	}
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}); err != nil {
		t.Fatal(err)
	}
	k, err := bridge.OpenKernel("br0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = k.Close() }()
	want := bridge.BridgeRules{DropLANBeacons: true}
	if err := k.Apply(bridge.SetBridgeRules{Rules: want}); err != nil {
		t.Fatal(err)
	}
	c, err := k.Current()
	if err != nil {
		t.Fatal(err)
	}
	if !c.Rules.Equal(want) {
		t.Fatalf("rules %+v, want %+v", c.Rules, want)
	}
}
