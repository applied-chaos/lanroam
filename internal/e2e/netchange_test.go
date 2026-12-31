package e2e

import (
	"strings"
	"testing"
	"time"
)

const pastSettleAndCheck = 5 * time.Second

func (r *rig) linkIdentity(name string) string {
	r.t.Helper()
	i, _, _ := strings.Cut(sh(r.t, "ip", "-n", nsClient, "-o", "link", "show", name), ":")
	return i
}

func (r *rig) lease() string {
	r.t.Helper()
	return sh(r.t, "ip", "-n", nsClient, "-4", "-o", "addr", "show", "dev", "lanroam-vx", "scope", "global")
}

func TestUnrelatedNetworkChangesKeepTheSession(t *testing.T) {
	r := newRig(t)
	r.enrol()

	changes := [][]string{
		{"link", "add", "other0", "type", "dummy"},
		{"addr", "add", "10.200.0.2/24", "dev", "other0"},
		{"addr", "add", "fd00:200::2/64", "dev", "other0", "nodad"},
		{"link", "set", "other0", "up"},
		{"route", "add", "10.201.0.0/16", "dev", "other0"},
		{"addr", "add", "203.0.113.50/24", "dev", "cu0"},
		{"addr", "del", "203.0.113.50/24", "dev", "cu0"},
		{"route", "flush", "10.201.0.0/16", "dev", "other0"}, // full mode has already removed it
		{"link", "set", "other0", "down"},
		{"addr", "del", "10.200.0.2/24", "dev", "other0"},
		{"link", "del", "other0"},
	}
	otherSubnetVPN := [][]string{
		{"link", "add", "othervpn0", "type", "wireguard"},
		{"addr", "add", "10.202.0.2/24", "dev", "othervpn0"},
		{"link", "set", "othervpn0", "up"},
		{"link", "del", "othervpn0"},
	}
	changes = append(changes, otherSubnetVPN...)

	for _, mode := range []string{"full", "subnet"} {
		t.Run(mode, func(t *testing.T) {
			r.t = t
			r.mustCLI("set", "mode", "Home", mode)
			r.mustCLI("up", "Home")
			defer r.mustCLI("down")
			eventually(t, "the LAN to answer", func() bool { return r.ping("192.168.160.20") })
			vx, wg, lease := r.linkIdentity("lanroam-vx"), r.linkIdentity("lanroam0"), r.lease()
			leaseAddr := strings.Fields(lease)[3]

			for _, c := range changes {
				sh(t, "ip", append([]string{"-n", nsClient}, c...)...)
				time.Sleep(pastSettleAndCheck)
				if out := r.daemon.out.String(); strings.Contains(out, "session lost") || strings.Contains(out, "reconnecting") {
					t.Fatalf("after ip %s the session was rebuilt:\n%s", strings.Join(c, " "), out)
				}
				if r.linkIdentity("lanroam-vx") != vx || r.linkIdentity("lanroam0") != wg || !strings.Contains(r.lease(), leaseAddr) {
					t.Fatalf("after ip %s the tunnel was made again", strings.Join(c, " "))
				}
				if out := r.mustCLI("status"); !strings.Contains(out, " connected ") || !r.ping("192.168.160.20") {
					t.Fatalf("after ip %s not connected:\n%s", strings.Join(c, " "), out)
				}
			}
		})
	}

	t.Run("control: losing the tunnel interface is noticed", func(t *testing.T) {
		r.t = t
		r.mustCLI("up", "Home")
		vx := r.linkIdentity("lanroam-vx")
		sh(t, "ip", "-n", nsClient, "link", "del", "lanroam-vx")
		eventually(t, "the session to be rebuilt", func() bool {
			out, err := try("ip", "-n", nsClient, "-o", "link", "show", "lanroam-vx")
			i, _, _ := strings.Cut(out, ":")
			return err == nil && i != vx && strings.Contains(r.daemon.out.String(), "session lost")
		})
		r.mustCLI("down")
	})
}
