package cli_test

import (
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/version"
)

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
