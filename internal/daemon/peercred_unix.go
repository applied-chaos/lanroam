//go:build !windows

package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"slices"
	"strconv"
	"time"
)

const denyHint = "run as root or join the lanroam group"

func (c Cred) privileged() bool { return c.UID == 0 }

// key tells callers apart for the connection caps.
func (c Cred) key() string { return strconv.FormatUint(uint64(c.UID), 10) }

func connCred(c net.Conn) (Cred, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return Cred{}, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return Cred{}, err
	}
	var cred Cred
	var inner error
	if err := raw.Control(func(fd uintptr) { cred, inner = peerCred(int(fd)) }); err != nil {
		return Cred{}, err
	}
	return cred, inner
}

func defaultAllowed() func(Cred) bool { return RootOrGroup(Group, SystemIsMember) }

// SystemIsMember looks group membership up in the system user database.
func SystemIsMember(c Cred, group string) bool {
	g, err := user.LookupGroup(group)
	if err != nil {
		return false
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(c.UID), 10))
	if err != nil {
		return false
	}
	gids, err := u.GroupIds()
	return err == nil && slices.Contains(gids, g.Gid)
}

// Running reports whether a daemon listens on the socket at path.
func Running(path string) bool {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// Listen opens the socket at path. Any local user may connect: Handler's peer-credential check is the gate, and it
// sees group membership as it is now, so a user added to the group needs no new login.
func Listen(path string) (net.Listener, error) {
	if Running(path) {
		return nil, fmt.Errorf("another lanroamd is already listening on %s", path)
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}
