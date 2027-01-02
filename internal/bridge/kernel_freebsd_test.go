package bridge_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
)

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
	sh("kldload -n if_wg if_vxlan if_bridge pf && sysctl net.link.bridge.pfil_member=1 net.link.bridge.pfil_onlyip=0 && ifconfig bridge create name br0 up && { pfctl -si | grep -q 'Status: Enabled' || pfctl -e; }")
	return func() bridge.Kernel { return bridge.NewFreeBSD("br0", bridge.ExecRunner) }
}

func TestReconcileRealFreeBSD(t *testing.T) {
	k := realBSD(t)
	reconcileSuite(t, k(), "br0")
}

func TestRemoteBridgeRealFreeBSD(t *testing.T) {
	k := realBSD(t)
	remoteSuite(t, k(), k)
	out, _ := exec.Command("pfctl", "-a", "lanroam", "-sr").CombinedOutput()
	if !strings.Contains(string(out), "lanroam") {
		t.Fatalf("pf anchor not loaded:\n%s", out)
	}
}

func TestBridgeWithNoDevicesRealFreeBSD(t *testing.T) {
	k := realBSD(t)
	d := loadFixture(t)
	d.Peers = nil
	cfg := bridge.Config{PrivateKey: wgtypes.Key{1}, ListenPort: 51899, HostBridge: "br0"}
	if _, err := bridge.Reconcile(k(), cfg, d); err != nil {
		t.Fatal(err)
	}
	if err := bridge.Health(k(), cfg, d); err != nil {
		t.Fatalf("a fresh process finds it unhealthy: %v", err)
	}
}

func TestAnchorRecoversRealFreeBSD(t *testing.T) {
	k := realBSD(t)
	d := bridgeWithRemote(t)
	cfg := bridge.Config{PrivateKey: wgtypes.Key{1}, ListenPort: 51899, HostBridge: "br0"}
	if _, err := bridge.Reconcile(k(), cfg, d); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("pfctl", "-a", "lanroam", "-F", "all").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if bridge.Health(k(), cfg, d) == nil {
		t.Fatal("healthy without its firewall rules")
	}
	if _, err := bridge.Reconcile(k(), cfg, d); err != nil {
		t.Fatal(err)
	}
	if err := bridge.Health(k(), cfg, d); err != nil {
		out, _ := exec.Command("sh", "-c", "pfctl -a lanroam -sn; pfctl -a lanroam -sr").CombinedOutput()
		t.Fatalf("not repaired: %v\n%s", err, out)
	}
}

func TestRevocationRealFreeBSD(t *testing.T) { revocationSuite(t, realBSD(t)()) }
