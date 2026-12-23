package daemon_test

import (
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/private"
)

var privileged = daemon.Cred{SID: "S-1-5-18"}

func runningPrivileged(t *testing.T) bool {
	t.Helper()
	self, err := private.Current()
	if err != nil {
		t.Fatal(err)
	}
	return self.Trusted
}
