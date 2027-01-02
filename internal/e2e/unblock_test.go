package e2e

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	localWebIPv4 = "198.18.0.1" // past the physical network's router
	localWebIPv6 = "2001:db8:99::1"
	localName    = "web.example.net" // only the physical network's DNS server knows it
)

// documentedCommand is the lanroamd command that pattern finds in a file users or the service manager rely on.
func documentedCommand(t *testing.T, file, pattern string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", file))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(pattern).FindSubmatch(b)
	if m == nil {
		t.Fatalf("%s has no command matching %s", file, pattern)
	}
	return strings.Fields(string(m[1]))
}

func TestACrashThatCannotRestartLeavesTheComputerOnline(t *testing.T) {
	r := newRig(t)
	// ip netns exec mounts this over /etc/resolv.conf, so lookups use what lanroamd leaves in it.
	etc := filepath.Join("/etc/netns", nsClient)
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(etc) })
	r.resolv, r.conf = filepath.Join(etc, "resolv.conf"), "nameserver "+localServer+"\n"
	sh(t, "ip", "-n", nsBridge, "addr", "add", localWebIPv4+"/32", "dev", "lo")
	sh(t, "ip", "-n", nsBridge, "addr", "add", localWebIPv6+"/128", "dev", "lo", "nodad")
	start(t, nsBridge, nil, "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--interface=bu0", "--bind-interfaces",
		"--address=/"+localName+"/"+localWebIPv4, "--no-resolv", "--no-hosts", "--pid-file=")
	r.enrol()

	works := func() map[string]bool {
		_, lookup := r.client("timeout", "5", "getent", "ahostsv4", localName)
		return map[string]bool{"IPv4": r.ping(localWebIPv4), "IPv6": r.ping(localWebIPv6), "DNS": lookup == nil}
	}
	wantAll := func(t *testing.T, when string, want bool) {
		t.Helper()
		for what, ok := range works() {
			if ok != want {
				t.Errorf("%s: %s works %v, want %v", when, what, ok, want)
			}
		}
	}
	state := func() string {
		t.Helper()
		return sh(t, "ip", "-n", nsClient, "route", "show") + sh(t, "ip", "-n", nsClient, "-6", "route", "show") + r.read(r.resolv)
	}
	eventually(t, "the local network before connecting", func() bool { w := works(); return w["IPv4"] && w["IPv6"] && w["DNS"] })
	before := state()

	for name, command := range map[string][]string{
		"service manager": documentedCommand(t, "packaging/linux/lanroamd.service", `(?m)^ExecStopPost=/usr/bin/(lanroamd .*)$`),
		"README":          documentedCommand(t, "README.md", "`sudo (lanroamd [^`]*)`"),
	} {
		t.Run(name, func(t *testing.T) {
			r.mustCLI("up", "Home")
			unblock := func() (string, error) {
				cmd := inNS(nsClient, append([]string{filepath.Join(builtBinDir, command[0])}, command[1:]...)...)
				cmd.Env = append(os.Environ(), r.daemonEnv()...)
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			if out, err := unblock(); err == nil || !r.ping("192.168.160.20") {
				t.Errorf("a running lanroamd was unblocked: %s", out)
			}
			r.bridgeOffline()
			defer r.bridgeOnline()
			r.daemon.kill()
			wantAll(t, "after the crash", false)

			for range 2 {
				if out, err := unblock(); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
			}
			wantAll(t, "after unblocking", true)
			if out, _ := r.client("nft", "list", "ruleset"); strings.Contains(out, "lanroam") {
				t.Errorf("left behind:\n%s", out)
			}
			if r.linkExists("lanroam-vx") || r.linkExists("lanroam0") {
				t.Error("the tunnel's interfaces are left")
			}
			if got := state(); got != before {
				t.Errorf("routes and resolv.conf were\n%s\nand are now\n%s", before, got)
			}
			t.Logf("resolv.conf: %q", r.read(r.resolv))
			r.startDaemon()
			r.mustCLI("down")
		})
	}
}
