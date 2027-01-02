//go:build unix

package bridge

import (
	"strings"
	"testing"
	"time"
)

func TestARunnerGivesUpOnAHungCommand(t *testing.T) {
	run := runnerWithin(100 * time.Millisecond)
	for name, script := range map[string]string{
		"hung": "exec sleep 60",
		"killed, but its child keeps output open": "sleep 60 & wait",
	} {
		start := time.Now()
		_, err := run(nil, "/bin/sh", "-c", script)
		if err == nil || !strings.Contains(err.Error(), "gave no answer within 100ms") {
			t.Errorf("%s: err %v", name, err)
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("%s: returned after %s", name, took)
		}
	}
	if out, err := run([]byte("in"), "/bin/cat"); err != nil || string(out) != "in" {
		t.Errorf("a quick command: %q, %v", out, err)
	}
}
