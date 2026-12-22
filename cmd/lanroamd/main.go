// Command lanroamd is the root-owned LANRoam daemon.
package main

import (
	"context"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/version"
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logs := daemon.NewLogRing(500)
	log.SetOutput(io.MultiWriter(os.Stderr, logs))

	// Listen first: it refuses when another lanroamd is running, and New replays the journal, which would
	// tear down that daemon's live session.
	sock := getenv("LANROAM_SOCKET", ipc.DefaultSocket)
	ln, err := daemon.Listen(sock)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.Remove(sock) }()

	stateDir := getenv("LANROAM_STATE_DIR", "/var/lib/lanroam")
	d, err := daemon.New(ctx, daemon.Config{
		StateDir: stateDir,
		AdminURL: daemon.ServerURL(os.Getenv("LANROAM_SERVER")),
		OS:       newOS(stateDir),
		Watch:    watch,
		Version:  version.String(),
		Logs:     logs,
	})
	if err != nil {
		_ = os.Remove(sock)
		log.Fatal(err)
	}
	if err := d.Serve(ctx, ln); err != nil {
		log.Fatal(err)
	}
}
