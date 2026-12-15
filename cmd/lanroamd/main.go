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

	stateDir := getenv("LANROAM_STATE_DIR", "/var/lib/lanroam")
	d, err := daemon.New(ctx, daemon.Config{
		StateDir: stateDir,
		AdminURL: daemon.ServerURL(os.Getenv("LANROAM_SERVER")),
		OS:       newOS(stateDir),
		Version:  version.String(),
		Logs:     logs,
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
	serveErr := d.Serve(ctx, ln)
	// ctx is done on SIGTERM; restore routes and DNS before exiting.
	if err := d.Shutdown(context.Background()); err != nil {
		log.Print(err)
	}
	if serveErr != nil {
		log.Fatal(serveErr)
	}
}
