package bridge_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/bridge"
)

// realBSD gives a test the host's own kernel with a fresh host bridge br0, and removes everything afterwards.
func realBSD(t *testing.T) func() bridge.Kernel {
	t.Helper()
	if os.Getenv("LANROAM_FREEBSD_TESTS") == "" {
		t.Skip("set LANROAM_FREEBSD_TESTS=1 (root, if_wg, if_vxlan, pf and wireguard-tools needed)")
	}
	sh := func(cmd string) {
		if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
	}
	clean := func() {
		_ = exec.Command("sh", "-c", `for i in $(ifconfig -l); do case $i in wg0|lrb*|lrd*|br0) ifconfig $i destroy;; esac; done; pfctl -a lanroam -F all`).Run()
	}
	clean()
	t.Cleanup(clean)
	sh("kldload -n if_wg if_vxlan if_bridge pf && ifconfig bridge create name br0 up")
	return func() bridge.Kernel { return bridge.NewFreeBSD("br0", bridge.ExecRunner) }
}

func TestReconcileRealFreeBSD(t *testing.T) {
	k := realBSD(t)
	reconcileSuite(t, k(), "br0")
}

// The Remote bridge role reuses the same host: its reconcile turns the Bridge's state into a Remote bridge's.
func TestRemoteBridgeRealFreeBSD(t *testing.T) {
	k := realBSD(t)
	remoteSuite(t, k(), k)
	out, _ := exec.Command("pfctl", "-a", "lanroam", "-sr").CombinedOutput()
	if !strings.Contains(string(out), "lanroam") {
		t.Fatalf("pf anchor not loaded:\n%s", out)
	}
}
