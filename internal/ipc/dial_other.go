//go:build !windows

package ipc

import (
	"context"
	"net"
)

// DefaultSocket is where lanroamd listens.
const DefaultSocket = "/var/run/lanroam.sock"

// DialConn opens a raw connection to the daemon.
func DialConn(ctx context.Context, path string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", path)
}
