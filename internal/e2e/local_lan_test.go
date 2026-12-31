package e2e

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalLANAccessOffKeepsTheVisitedNetworkOut(t *testing.T) {
	r := newRig(t)
	const (
		printer   = "10.20.0.1"
		laptop    = "10.20.0.2"
		nextRoom  = "10.30.0.1"
		homeHost  = "192.168.160.20"
		laptop6   = "2001:db8:113::2"
		offStatus = "Local LAN    Off while connected"
	)
	addr := func(ns, dev, prefix string) { t.Helper(); sh(t, "ip", "-n", ns, "addr", "add", prefix, "dev", dev) }
	addr(nsBridge, "bu0", printer+"/24")
	addr(nsClient, "cu0", laptop+"/24")
	addr(nsBridge, "bu1", nextRoom+"/24")
	addr(nsClient, "cu1", "10.30.0.2/24")
	reachedFromOutside := func() bool {
		return inNS(nsBridge, "ping", "-c", "1", "-W", "1", laptop).Run() == nil
	}
	policy := func(allowed bool) {
		r.admin.Change(func() { r.admin.LocalLANAccess, r.admin.ManagedSettings = &allowed, []string{"local_lan_access"} })
	}
	saysOff := func() bool { out, _ := r.cli("status"); return strings.Contains(out, offStatus) }
	wantClosed := func(when string) {
		t.Helper()
		if !r.ping(homeHost) {
			t.Errorf("%s: the home LAN is unreachable", when)
		}
		for _, a := range []string{printer, nextRoom} {
			if r.ping(a) {
				t.Errorf("%s: %s answers", when, a)
			}
		}
		if reachedFromOutside() {
			t.Errorf("%s: the visited network can connect to this computer", when)
		}
	}
	wantOpen := func(when string) {
		t.Helper()
		if !r.ping(printer) || !reachedFromOutside() {
			t.Errorf("%s: the visited network is still blocked", when)
		}
	}

	r.enrol()
	r.mustCLI("up", "Home")
	wantOpen("allowed")

	policy(false)
	eventually(t, "the policy to apply while connected", func() bool { return saysOff() && !r.ping(printer) && r.ping(homeHost) })
	wantClosed("connected")

	sh(t, "ip", "-n", nsBridge, "-6", "neigh", "flush", "dev", "bu0")
	_ = inNS(nsBridge, "ping", "-c", "1", "-W", "1", laptop6).Run()
	if out := sh(t, "ip", "-n", nsBridge, "-6", "neigh", "show", laptop6, "dev", "bu0"); !strings.Contains(out, "lladdr") {
		t.Errorf("neighbour discovery is blocked: %q", out)
	}

	// The visited network has the home LAN's own subnet.
	addr(nsClient, "cu0", "192.168.160.77/24")
	eventually(t, "home addresses to win", func() bool { return r.ping(homeHost) })
	leaks := r.localNetworkSees("icmp and dst net 192.168.160.0/24")
	wantClosed("same subnet as home")
	if got := packets(leaks); len(got) > 0 {
		t.Errorf("home traffic left by the visited network:\n%s", strings.Join(got, "\n"))
	}
	sh(t, "ip", "-n", nsClient, "addr", "del", "192.168.160.77/24", "dev", "cu0")

	sh(t, "ip", "-n", nsClient, "route", "replace", "default", "via", "203.0.114.1", "dev", "cu1")
	eventually(t, "the session on another network", func() bool { return r.ping(homeHost) })
	wantClosed("moved to another network")
	sh(t, "ip", "-n", nsClient, "route", "replace", "default", "via", localServer, "dev", "cu0")
	eventually(t, "the session back on the first network", func() bool { return r.ping(homeHost) })

	r.admin.Change(func() { r.admin.BlockReconnecting = true })
	eventually(t, "blocking while reconnecting", func() bool { return strings.Contains(r.mustCLI("status", "--json"), `"block_reconnecting": true`) })
	r.bridgeOffline()
	sh(t, "ip", "-n", nsClient, "link", "del", "lanroam-vx")
	eventually(t, "the block while reconnecting", r.saysBlocked)
	if r.ping(printer) || reachedFromOutside() {
		t.Error("the visited network is open while reconnecting")
	}
	r.bridgeOnline()
	eventually(t, "the session to come back", func() bool { return !r.held() && r.ping(homeHost) })
	wantClosed("after reconnecting")

	r.daemon.kill()
	if r.ping(printer) {
		t.Error("setup: a crash left nothing to clean up")
	}
	// What the service manager runs when the service stops for any reason.
	if out, err := r.client(filepath.Join(r.bins, "lanroamd"), "unblock"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	wantOpen("after a crash")

	r.startDaemon()
	eventually(t, "the session to be restored", func() bool { return r.ping(homeHost) && !r.ping(printer) })
	wantClosed("after a restart")

	policy(true)
	eventually(t, "access to be allowed again", func() bool { return r.ping(printer) && !saysOff() })
	policy(false)
	eventually(t, "access to be off again", func() bool { return !r.ping(printer) && r.ping(homeHost) })
	r.mustCLI("down")
	wantOpen("disconnected")
}
