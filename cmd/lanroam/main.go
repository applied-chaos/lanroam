// Command lanroam is the LANRoam command line client.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime"

	"github.com/applied-chaos/lanroam/internal/cli"
	"github.com/applied-chaos/lanroam/internal/ipc"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	host, _ := os.Hostname()
	socket := os.Getenv("LANROAM_SOCKET")
	if socket == "" {
		socket = ipc.DefaultSocket
	}
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, cli.Env{Socket: socket, Hostname: host, OS: runtime.GOOS}))
}
