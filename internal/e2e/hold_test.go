package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	bridgeHost  = "bridge.example.net"
	localServer = "203.0.113.1" // the physical network's router and DNS server, and where the Bridge answers
)

// localNetworkSees captures what the Client sends out of cu0 that filter matches.
func (r *rig) localNetworkSees(filter string) *proc {
	r.t.Helper()
	p := start(r.t, nsBridge, nil, "tcpdump", "-i", "bu0", "-Q", "in", "-n", "-l", filter)
	eventually(r.t, "tcpdump", func() bool { return strings.Contains(p.out.String(), "listening on") })
	return p
}

func packets(p *proc) (out []string) {
	for _, l := range strings.Split(p.out.String(), "\n") {
		if strings.Contains(l, " > ") {
			out = append(out, l)
		}
	}
	return out
}

// browse sends what programs would, as root and as an ordinary user.
func (r *rig) browse() {
	const traffic = `for a in 203.0.113.1/80 198.18.0.1/443 2001:db8:113::1/443 2001:db8:99::1/443; do
		timeout 0.2 bash -c "echo x >/dev/tcp/$a"; echo x >/dev/udp/$a; done
	for p in 53 5353 5355 137; do echo x >/dev/udp/198.18.0.1/$p; echo x >/dev/udp/2001:db8:99::1/$p; done
	true`
	_, _ = r.client("bash", "-c", traffic)
	_, _ = r.client("setpriv", "--reuid=65534", "--clear-groups", "bash", "-c", traffic+"; echo x >/dev/udp/"+localServer+"/53")
}

// bridgeOffline drops what reaches the Bridge. Killing its process is not enough: the kernel tunnel answers without it.
func (r *rig) bridgeOffline() {
	r.t.Helper()
	sh(r.t, "ip", "netns", "exec", nsBridge, "nft", "add table inet off; add chain inet off in { type filter hook input priority 0; }; add rule inet off in udp dport 51820 drop")
}

func (r *rig) bridgeOnline() {
	r.t.Helper()
	sh(r.t, "ip", "netns", "exec", nsBridge, "nft", "delete table inet off")
}

func (r *rig) held() bool {
	out, _ := r.client("nft", "list", "tables")
	return strings.Contains(out, "lanroam_hold")
}

func (r *rig) saysBlocked() bool {
	out, _ := r.cli("status")
	return strings.Contains(out, "Traffic is blocked")
}

func TestTrafficStaysBlockedWhileReconnecting(t *testing.T) {
	r := newRig(t)
	// ip netns exec mounts this over /etc/resolv.conf.
	etc := filepath.Join("/etc/netns", nsClient)
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(etc) })
	if err := os.WriteFile(filepath.Join(etc, "resolv.conf"), []byte("nameserver "+localServer+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	start(t, nsBridge, nil, "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--interface=bu0", "--bind-interfaces",
		"--address=/"+bridgeHost+"/"+localServer, "--no-resolv", "--no-hosts", "--pid-file=")
	r.conf = "nameserver " + localServer + "\n"
	r.enrol()
	r.admin.SetBlockReconnecting(true)
	r.admin.Lock()
	r.admin.Endpoint = bridgeHost + ":51820"
	r.admin.Unlock()

	lose := func(t *testing.T) {
		t.Helper()
		sh(t, "ip", "-n", nsClient, "link", "del", "lanroam-vx")
		eventually(t, "the block", r.saysBlocked)
	}
	const (
		reconnecting = "(udp dst port 51820) or (udp dst port 53 and dst host " + localServer + ")"
		discovery    = "(icmp6 and ip6[40] >= 131 and ip6[40] <= 136) or (ip6[6] = 0)"
		others       = "(ip or ip6) and not (" + reconnecting + ") and not (" + discovery + ")"
	)

	t.Run("nothing else leaves through failed reconnects", func(t *testing.T) {
		r.mustCLI("up", "Home")
		r.bridgeOffline()
		lose(t)
		leaks := r.localNetworkSees(others)
		attempts := r.localNetworkSees(reconnecting)
		failed := func() int { return strings.Count(r.daemon.out.String(), "reconnect failed") }
		for was, end := failed(), time.Now().Add(3*time.Minute); failed() < was+2; {
			if time.Now().After(end) {
				t.Fatal("no two failed reconnects")
			}
			if !r.held() || !r.saysBlocked() {
				t.Fatal("the block was lifted while reconnecting")
			}
			r.browse()
		}
		if got := packets(leaks); len(got) > 0 {
			t.Errorf("left while blocked:\n%s", strings.Join(got, "\n"))
		}
		seen := strings.Join(packets(attempts), "\n")
		if !strings.Contains(seen, localServer+".51820: UDP") {
			t.Errorf("the Client could not try the Bridge:\n%s", seen)
		}
		if !strings.Contains(seen, bridgeHost) {
			t.Errorf("the Client could not look up the Bridge:\n%s", seen)
		}
		for l := range strings.SplitSeq(seen, "\n") {
			if strings.Contains(l, localServer+".53:") && !strings.Contains(l, bridgeHost+".") {
				t.Errorf("another lookup left: %s", l)
			}
		}
		r.bridgeOnline()
		for end := time.Now().Add(2 * time.Minute); r.held(); time.Sleep(time.Second) {
			if time.Now().After(end) {
				t.Fatal("did not reconnect through the block")
			}
		}
		if r.saysBlocked() || !r.ping("192.168.160.20") {
			t.Fatal("not back on the home LAN")
		}
	})

	online := func(t *testing.T) {
		t.Helper()
		if r.held() {
			t.Fatal("still blocked")
		}
		if !r.ping(localServer) || !r.ping(localIPv6Host) {
			t.Fatal("the local network is unreachable")
		}
	}

	t.Run("disconnecting unblocks at once", func(t *testing.T) {
		r.bridgeOffline()
		lose(t)
		began := time.Now()
		r.mustCLI("down")
		if d := time.Since(began); d > 5*time.Second {
			t.Errorf("took %s", d)
		}
		online(t)
		seen := r.localNetworkSees(others)
		r.browse()
		eventually(t, "ordinary traffic", func() bool { return len(packets(seen)) > 10 })
	})

	t.Run("a killed lanroamd does not leave the computer offline", func(t *testing.T) {
		r.bridgeOnline()
		r.mustCLI("up", "Home")
		r.bridgeOffline()
		lose(t)
		r.daemon.kill()
		if !r.held() {
			t.Fatal("setup: nothing left to clean up")
		}
		// What the service manager runs when the service stops for any reason.
		if out, err := r.client(filepath.Join(builtBinDir, "lanroamd"), "unblock"); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if r.held() {
			t.Fatal("unblock left the block")
		}
	})

	t.Run("a restarted lanroamd removes a block before it reads its journal", func(t *testing.T) {
		r.startDaemon()
		r.mustCLI("down")
		r.bridgeOnline()
		r.mustCLI("up", "Home")
		r.bridgeOffline()
		lose(t)
		r.daemon.kill()
		journal := filepath.Join(r.state, "journal")
		was := r.read(journal)
		if err := os.WriteFile(journal, []byte("damaged\n"+was), 0o600); err != nil {
			t.Fatal(err)
		}
		broken := start(t, nsClient, []string{"LANROAM_STATE_DIR=" + r.state, "LANROAM_SOCKET=" + r.sock}, filepath.Join(builtBinDir, "lanroamd"))
		<-broken.done
		if r.held() {
			t.Fatal("still blocked")
		}
		if err := os.WriteFile(journal, []byte(was), 0o600); err != nil {
			t.Fatal(err)
		}
		r.startDaemon()
		r.mustCLI("down")
		online(t)
	})
}
