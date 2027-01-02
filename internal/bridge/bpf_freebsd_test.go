package bridge

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func freeBSDShell(t *testing.T, cleanup string) func(format string, args ...any) string {
	t.Helper()
	if os.Getenv("LANROAM_FREEBSD_TESTS") == "" {
		t.Skip("set LANROAM_FREEBSD_TESTS=1 (root, if_wg, if_vxlan, pf and wireguard-tools needed)")
	}
	clean := func() { _ = exec.Command("sh", "-c", cleanup).Run() }
	clean()
	t.Cleanup(clean)
	return func(format string, args ...any) string {
		t.Helper()
		cmd := fmt.Sprintf(format, args...)
		out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
		return strings.TrimSpace(string(out))
	}
}

func testBeacon(source byte) []byte {
	f := make([]byte, 60)
	copy(f, []byte{0x03, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, source})
	binary.BigEndian.PutUint16(f[12:], beaconEtherType)
	return f
}

func heardFrom(tap *bpfTap, source byte, within time.Duration) bool {
	for end := time.Now().Add(within); time.Now().Before(end); {
		if f, ok := tap.next(50 * time.Millisecond); ok && len(f.b) > 11 && f.b[11] == source {
			return true
		}
	}
	return false
}

func TestBPFRecoversWhenAPortIsRecreatedRealFreeBSD(t *testing.T) {
	sh := freeBSDShell(t, "ifconfig lrta destroy")
	create := func() {
		sh(`kldload -n if_epair && a=$(ifconfig epair create) && ifconfig "$a" name lrta && ifconfig "${a%%a}b" name lrtb && ifconfig lrta up && ifconfig lrtb up`)
	}
	index := func(name string) int {
		i, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		return i.Index
	}
	create()
	tap, err := openBPFTap(beaconFilter())
	if err != nil {
		t.Fatal(err)
	}
	defer tap.close()
	out := bpfWriters{open: openBPFPort, openByPort: map[string]bpfWriter{}}
	defer out.closeAllExcept(nil)
	crosses := func(source byte) {
		t.Helper()
		var err error
		for range 20 {
			if werr := tap.watch(map[string]int{"lrtb": index("lrtb")}); werr != nil {
				err = werr
			} else if err = out.send(tunnelPort{name: "lrta", index: index("lrta")}, testBeacon(source)); err == nil && heardFrom(tap, source, 250*time.Millisecond) {
				return
			}
		}
		t.Fatalf("no frame crossed: %v", err)
	}
	crosses(1)
	sh("ifconfig lrta destroy")
	create()
	crosses(2)
}

func TestTunnelsTakeOnlyTheirOwnPeersTrafficRealFreeBSD(t *testing.T) {
	sh := freeBSDShell(t, `jail -r lrfar; pfctl -d; pfctl -F all; pfctl -a lanroam -F all
		for i in $(ifconfig -l); do case $i in wg0|lrb*|lrd*|br0|lrta) ifconfig $i destroy;; esac; done`)
	sh(`kldload -n if_wg if_vxlan if_bridge if_epair pf && sysctl net.link.bridge.pfil_member=1 net.link.bridge.pfil_onlyip=0`)
	sh(`ifconfig bridge create name br0 up && a=$(ifconfig epair create) && ifconfig "$a" name lrta && ifconfig lrta inet 192.0.2.1/30 up &&
		jail -c name=lrfar path=/ vnet persist && ifconfig "${a%%a}b" vnet lrfar && jexec lrfar ifconfig "${a%%a}b" inet 192.0.2.2/30 up`)
	sh(`printf 'rdr-anchor "lanroam"\nanchor "lanroam"\n' | pfctl -f - && pfctl -e`)

	self, _ := wgtypes.GeneratePrivateKey()
	far, _ := wgtypes.GeneratePrivateKey()
	other, _ := wgtypes.GeneratePrivateKey()
	local, farIP, otherIP := netip.MustParseAddr("100.96.0.1"), netip.MustParseAddr("100.96.0.3"), netip.MustParseAddr("100.96.0.4")
	psk := wgtypes.Key{1}
	d := Desired{Subnet: netip.MustParsePrefix("100.96.0.0/16"), MTU: 1420, Keepalive: 25, Peers: []Peer{
		{Key: far.PublicKey(), Address: farIP, PSK: psk, Link: RemoteBridgeLink{VNI: 1001}},
		{Key: other.PublicKey(), Address: otherIP, PSK: psk, Link: RemoteBridgeLink{VNI: 1002}},
	}}
	k := NewFreeBSD("br0", ExecRunner)
	if _, err := Reconcile(k, Config{PrivateKey: self, ListenPort: 51899, HostBridge: "br0"}, d); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	keyFile, pskFile := filepath.Join(dir, "key"), filepath.Join(dir, "psk")
	for file, key := range map[string]wgtypes.Key{keyFile: far, pskFile: psk} {
		if err := os.WriteFile(file, []byte(key.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sh(`jexec lrfar sh -c 'ifconfig wg create name wgfar && wg set wgfar private-key %s peer %s preshared-key %s endpoint 192.0.2.1:51899 allowed-ips %s/32 &&
		ifconfig wgfar inet %s/16 mtu 1420 up'`, keyFile, self.PublicKey(), pskFile, local, farIP)

	ifs, err := k.ifconfigAll()
	if err != nil {
		t.Fatal(err)
	}
	tap, err := openBPFTap(beaconFilter())
	if err != nil {
		t.Fatal(err)
	}
	defer tap.close()
	watched := map[string]int{}
	for _, name := range []string{PortName(1001), PortName(1002)} {
		i, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		watched[name] = i.Index
	}
	if err := tap.watch(watched); err != nil {
		t.Fatal(err)
	}
	send := func(source byte, vni int, port uint16) {
		t.Helper()
		packet := make([]byte, 8, 68)
		packet[0] = 0x08
		binary.BigEndian.PutUint32(packet[4:], uint32(vni)<<8)
		cmd := exec.Command("jexec", "lrfar", "nc", "-u", "-w", "1", local.String(), fmt.Sprint(port))
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_, werr := in.Write(append(packet, testBeacon(source)...))
		if err := in.Close(); err != nil || werr != nil {
			t.Fatal(werr, err)
		}
		_ = cmd.Wait() // nc's exit code only says whether anything answered
	}

	arrived := false
	for try := 0; try < 10 && !arrived; try++ {
		send(1, 1001, 4789)
		arrived = heardFrom(tap, 1, time.Second)
	}
	if !arrived {
		t.Fatalf("the peer's own traffic did not arrive\n%s", sh("wg show wg0 latest-handshakes; pfctl -a lanroam -vsr; pfctl -a lanroam -vsn; pfctl -ss; netstat -s -p udp"))
	}
	for source, port := range map[byte]uint16{2: 4789, 3: ifs[PortName(1002)].vxlan.local.Port()} {
		send(source, 1002, port)
		if heardFrom(tap, source, 2*time.Second) {
			t.Errorf("a peer reached another peer's tunnel through port %d", port)
		}
	}
}
