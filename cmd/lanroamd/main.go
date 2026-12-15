// Command lanroamd is the root-owned LANRoam daemon.
package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/version"
)

// noDataPlane refuses every undo until a real OS backend exists, so no journalled change is silently dropped.
type noDataPlane struct{}

func (noDataPlane) Undo(_ context.Context, op journal.Op) error {
	return errors.New("no data plane backend to undo " + op.Kind)
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	server := os.Getenv("LANROAM_SERVER")
	if server == "" {
		log.Fatal("LANROAM_SERVER (Admin base URL) is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	d, err := daemon.New(ctx, daemon.Config{
		StateDir: getenv("LANROAM_STATE_DIR", "/var/lib/lanroam"),
		AdminURL: server,
		OS:       noDataPlane{},
		Version:  version.String(),
	})
	if err != nil {
		log.Fatal(err)
	}
	sock := getenv("LANROAM_SOCKET", ipc.DefaultSocket)
	ln, err := daemon.Listen(sock, "lanroam")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.Remove(sock) }()
	if err := d.Serve(ctx, ln); err != nil {
		log.Fatal(err)
	}
}
