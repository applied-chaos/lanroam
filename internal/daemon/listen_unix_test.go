//go:build !windows

package daemon_test

import (
	"os"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/testsock"
)

var privileged = daemon.Cred{UID: 0}

func runningPrivileged(*testing.T) bool { return os.Getuid() == 0 }

func TestListenIsConnectableByEveryone(t *testing.T) {
	t.Parallel()
	sock := testsock.Path(t)
	ln, err := daemon.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode %v, want 0666: the peer check is the only gate", fi.Mode().Perm())
	}
}
