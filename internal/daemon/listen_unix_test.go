//go:build !windows

package daemon_test

import (
	"net"
	"os"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/testsock"
)

var privileged = daemon.Cred{UID: 0}

func runningPrivileged(*testing.T) bool { return os.Getuid() == 0 }

func TestRunningSeesOnlyALiveDaemon(t *testing.T) {
	t.Parallel()
	sock := testsock.Path(t)
	if daemon.Running(sock) {
		t.Fatal("running with no socket")
	}
	ln, err := daemon.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false) // as a killed daemon leaves it
	if !daemon.Running(sock) {
		t.Error("a listening daemon was not seen")
	}
	_ = ln.Close()
	if daemon.Running(sock) {
		t.Error("running after the daemon died")
	}
}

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
