// Command lanroamd is the root-owned LANRoam daemon.
package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/machineid"
	"github.com/applied-chaos/lanroam/internal/safetext"
	"github.com/applied-chaos/lanroam/internal/version"
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func newLogger(logTo io.Writer, logs *daemon.LogRing) *slog.Logger {
	return slog.New(slog.NewMultiHandler(slog.NewJSONHandler(safetext.JSONWriter(logTo), nil), logs))
}

func main() {
	logTo := stderr()
	slog.SetDefault(slog.New(slog.NewJSONHandler(safetext.JSONWriter(logTo), nil)))
	if handled, err := osMain(os.Args[1:]); handled {
		if err != nil {
			slog.Error("lanroamd failed", "err", err)
			os.Exit(exitCode(err))
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, logTo, func() {}); err != nil {
		slog.Error("lanroamd failed", "err", err)
		os.Exit(1)
	}
}

// serve runs the daemon until ctx ends. It calls ready once the local API answers.
func serve(ctx context.Context, logTo io.Writer, ready func()) error {
	logs := daemon.NewLogRing(500)
	slog.SetDefault(newLogger(logTo, logs))

	// Listen first: it refuses when another lanroamd is running, and New replays the journal, which would
	// tear down that daemon's live session.
	sock := getenv("LANROAM_SOCKET", ipc.DefaultSocket)
	ln, err := daemon.Listen(sock)
	if err != nil {
		return err
	}
	defer removeSocket(sock)

	stateDir, err := stateDir()
	if err != nil {
		_ = ln.Close()
		return err
	}
	d, err := daemon.New(ctx, daemon.Config{
		StateDir:  stateDir,
		AdminURL:  daemon.ServerURL(os.Getenv("LANROAM_SERVER")),
		OS:        newOS(stateDir),
		Watch:     watch,
		Underlay:  underlay,
		Version:   version.String(),
		MachineID: sync.OnceValue(machineid.Get),
		Logs:      logs,
		Follow:    true,
	})
	if err != nil {
		_ = ln.Close()
		return err
	}
	ready()
	return d.Serve(ctx, ln)
}
