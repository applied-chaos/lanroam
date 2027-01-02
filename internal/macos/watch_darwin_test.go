package macos

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRouteChangesIgnoresLookups(t *testing.T) {
	for typ, want := range map[byte]bool{unix.RTM_GET: false, unix.RTM_MISS: false, unix.RTM_ADD: true, unix.RTM_DELETE: true, unix.RTM_NEWADDR: true, unix.RTM_IFINFO: true} {
		if got := isChange([]byte{4, 0, unix.RTM_VERSION, typ}); got != want {
			t.Errorf("type %#x: %v", typ, got)
		}
	}
	if isChange(nil) {
		t.Error("an empty message is a change")
	}
}

func TestRouteChangesEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, err := routeChanges(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cmdRoute, "-n", "get", "127.0.0.1").CombinedOutput(); err != nil || !strings.Contains(string(out), "lo0") {
		t.Fatalf("%v: %s", err, out)
	}
	cancel()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case _, ok := <-raw:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("still reading the routing socket")
		}
	}
}
