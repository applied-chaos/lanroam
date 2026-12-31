package cli_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/version"
)

func (r *rig) simulateAdminChange() {
	r.t.Helper()
	if _, err := ipc.Dial(r.sock).Refresh(context.Background(), "Home"); err != nil {
		r.t.Fatal(err)
	}
	r.run("set", "mode", "Home", "full")
}

func TestStatusSaysToDisconnectBeforeUpdatingWhileTrafficIsBlocked(t *testing.T) {
	r := newRig(t)
	r.admin.SetBlockReconnecting(true)
	r.run("login")
	r.run("up")
	r.admin.SetUpdateRequired(&version.Requirement{MinimumVersion: "10.0.0", Deadline: time.Date(2030, 1, 5, 12, 0, 0, 0, time.UTC), Blocked: true})
	r.simulateAdminChange()

	const want = "Warning      Traffic is blocked: run lanroam down before downloading the update."
	code, out, errs := r.run("status")
	if code != 0 || !strings.Contains(out, want) || strings.Contains(out, "without LANRoam") {
		t.Fatalf("status %d\n%s\n%s", code, out, errs)
	}
}

func TestUpAndStatusSayWhenAnUpdateIsRequired(t *testing.T) {
	r := newRig(t)
	r.run("login")
	need := &version.Requirement{MinimumVersion: "10.0.0", Deadline: time.Date(2030, 1, 5, 12, 0, 0, 0, time.UTC)}
	r.admin.SetUpdateRequired(need)

	const soon, how = "Update required: LANRoam 10.0.0 or newer by 5 Jan 2030", `Run "sudo lanroam update"`
	for _, cmd := range []string{"up", "status"} {
		if code, out, errs := r.run(cmd); code != 0 || !strings.Contains(out, soon) || !strings.Contains(out, how) {
			t.Fatalf("%s %d\n%s\n%s", cmd, code, out, errs)
		}
	}

	r.run("down")
	blocked := *need
	blocked.Blocked = true
	r.admin.SetUpdateRequired(&blocked)
	if code, _, errs := r.run("up"); code == 0 || !strings.Contains(errs, "update required") || !strings.Contains(errs, how) {
		t.Fatalf("up %d %s", code, errs)
	}
	code, out, _ := r.run("status")
	for _, want := range []string{"update required", "Not connected until you update to LANRoam 10.0.0 or newer.", how} {
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("status %d, no %q\n%s", code, want, out)
		}
	}
	if strings.Contains(out, "Error  ") {
		t.Fatalf("says it twice:\n%s", out)
	}
}
