// Command lanroam is the LANRoam command line client.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"

	"github.com/applied-chaos/lanroam/internal/cli"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/update"
	"github.com/applied-chaos/lanroam/internal/version"
)

func main() { os.Exit(run()) }

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	host, _ := os.Hostname()
	socket := os.Getenv("LANROAM_SOCKET")
	if socket == "" {
		socket = ipc.DefaultSocket
	}
	daemonDir := ""
	if runtime.GOOS == "darwin" {
		daemonDir = "/Library/Application Support/LANRoam/bin"
	}
	up := func(ctx context.Context, w io.Writer, rc bool, pinned string) error {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("find the installed lanroam: %w", err)
		}
		return update.Run(ctx, update.Options{
			BaseURL: update.DefaultBaseURL, Current: version.String(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
			Exe: exe, DaemonDir: daemonDir, PackageDir: "/usr/bin", Prerelease: rc, Version: pinned,
			Exec: func(name string, args ...string) error {
				c := exec.CommandContext(ctx, name, args...)
				c.Stdout, c.Stderr = w, w
				return c.Run()
			},
			Has: func(n string) bool { _, err := exec.LookPath(n); return err == nil },
		}, w)
	}
	if runtime.GOOS == "windows" {
		up = nil // the installer updates the app and service together
	}
	return cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, cli.Env{Socket: socket, Hostname: host, OS: runtime.GOOS, Stdin: os.Stdin, Token: os.Getenv("LANROAM_TOKEN"), Update: up, OpenURL: opener()})
}
