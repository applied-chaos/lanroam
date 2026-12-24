package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/applied-chaos/lanroam/internal/private"
)

// DefaultSocket is where lanroamd listens.
const DefaultSocket = `\\.\pipe\lanroam`

// PipeAccess is read and write without FILE_CREATE_PIPE_INSTANCE, which GENERIC_WRITE includes: with it any user
// could serve the daemon's own pipe name.
const PipeAccess = 0x0012019b

// DialConn opens a raw connection to the daemon, after checking who serves the pipe: sign-in codes go over it.
func DialConn(ctx context.Context, path string) (net.Conn, error) {
	// Identification lets the server see who is calling but not act as them.
	c, err := winio.DialPipeAccessImpLevel(ctx, path, PipeAccess, winio.PipeImpLevelIdentification)
	if err != nil {
		return nil, err
	}
	if err := checkServer(c, path); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func checkServer(c net.Conn, path string) error {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("not a named pipe")
	}
	owner, err := private.OwnerOf(windows.Handle(f.Fd()), windows.SE_KERNEL_OBJECT)
	if err != nil {
		return fmt.Errorf("check who serves %s: %w", path, err)
	}
	self, err := private.Current()
	if err != nil {
		return err
	}
	// A daemon run by hand for development belongs to its user, and never has the default name's trust.
	own := owner == self.SID && !strings.EqualFold(path, DefaultSocket)
	if !own && !(private.Self{Trusted: true}).TrustsOwner(owner) {
		return fmt.Errorf("%s is not served by the LANRoam service", path)
	}
	return nil
}
