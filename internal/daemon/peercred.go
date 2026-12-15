package daemon

import (
	"errors"
	"net"
	"os/user"
	"slices"
	"strconv"
)

// Cred identifies the process on the other end of the socket.
type Cred struct{ UID uint32 }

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

// RootOrGroup allows root and members of group. isMember reports group membership for a uid.
func RootOrGroup(group string, isMember func(uid uint32, group string) bool) func(Cred) bool {
	return func(c Cred) bool { return c.UID == 0 || isMember(c.UID, group) }
}

// SystemIsMember looks group membership up in the system user database.
func SystemIsMember(uid uint32, group string) bool {
	g, err := user.LookupGroup(group)
	if err != nil {
		return false
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false
	}
	gids, err := u.GroupIds()
	return err == nil && slices.Contains(gids, g.Gid)
}
