package daemon

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/user"
	"runtime"
	"slices"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/private"
)

const (
	denyHint  = "run as administrator or join the lanroam group"
	systemSID = "S-1-5-18"
)

func (c Cred) privileged() bool { return c.SID == systemSID || c.Admin }

// key tells callers apart for the connection caps.
func (c Cred) key() string { return c.SID }

var procImpersonate = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// connCred asks Windows who opened the pipe. The process ID would not do: IDs are reused.
func connCred(c net.Conn) (Cred, error) {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return Cred{}, errors.New("not a named pipe connection")
	}
	type result struct {
		cred Cred
		err  error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		cred, err := impersonated(f.Fd())
		if rerr := windows.RevertToSelf(); rerr != nil {
			// Ending the goroutine while locked ends its thread, so no other code runs as the caller.
			done <- result{err: fmt.Errorf("stop acting as the caller: %w", rerr)}
			return
		}
		runtime.UnlockOSThread()
		done <- result{cred, err}
	}()
	r := <-done
	return r.cred, r.err
}

func impersonated(pipe uintptr) (Cred, error) {
	if ok, _, err := procImpersonate.Call(pipe); ok == 0 {
		return Cred{}, fmt.Errorf("identify the caller: %w", err)
	}
	var t windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &t); err != nil {
		return Cred{}, fmt.Errorf("identify the caller: %w", err)
	}
	defer func() { _ = t.Close() }()
	u, err := t.GetTokenUser()
	if err != nil {
		return Cred{}, err
	}
	gs, err := t.GetTokenGroups()
	if err != nil {
		return Cred{}, err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return Cred{}, err
	}
	cred := Cred{SID: u.User.Sid.String()}
	for _, g := range gs.AllGroups() {
		// An unelevated administrator holds Administrators for deny checks only, so it is not enabled.
		if g.Attributes&windows.SE_GROUP_ENABLED == 0 || g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
			continue
		}
		cred.Admin = cred.Admin || g.Sid.Equals(admins)
		cred.Groups = append(cred.Groups, g.Sid.String())
	}
	return cred, nil
}

// defaultAllowed also lets in the user of an unelevated daemon, who controls that process anyway. The installed
// service is never one.
func defaultAllowed() func(Cred) bool {
	self, err := private.Current()
	return allowedBy(self, err == nil, RootOrGroup(Group, SystemIsMember))
}

func allowedBy(self private.Self, known bool, others func(Cred) bool) func(Cred) bool {
	return func(c Cred) bool { return (known && !self.Trusted && c.SID == self.SID) || others(c) }
}

// SystemIsMember looks membership of a local group up in the account database, so a user just added needs no new
// sign-in. The caller's token decides only when that lookup fails, as it can for a domain account off its network.
func SystemIsMember(c Cred, group string) bool {
	host, err := windows.ComputerName()
	if err != nil {
		return false
	}
	g, err := user.LookupGroup(host + `\` + group)
	if err != nil {
		return false
	}
	return memberOf(c, g.Gid, func(sid string) ([]string, error) {
		u, err := user.LookupId(sid)
		if err != nil {
			return nil, err
		}
		return u.GroupIds()
	})
}

func memberOf(c Cred, gid string, lookup func(sid string) ([]string, error)) bool {
	gids, err := lookup(c.SID)
	if err != nil {
		slog.Warn("cannot look up user groups; using sign-in token", "sid", c.SID, "err", err)
		gids = c.Groups
	}
	return slices.Contains(gids, gid)
}

// pipeAccess lets any local signed-in user connect; the peer check is the gate. They get no right to add an
// instance of the pipe, which would let them receive other users' connections.
func pipeAccess(self private.Self) string {
	s := fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x%x;;;AU)", ipc.PipeAccess)
	if !self.Trusted {
		s += "(A;;GA;;;" + self.SID + ")"
	}
	return s
}

// Listen opens the named pipe at path. It fails when any process already serves that name.
func Listen(path string) (net.Listener, error) {
	self, err := private.Current()
	if err != nil {
		return nil, err
	}
	return listen(path, "O:"+self.Owner()+pipeAccess(self))
}

func listen(path, sddl string) (net.Listener, error) {
	ln, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: sddl, InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
		return nil, fmt.Errorf("another process is already listening on %s: %w", path, err)
	}
	return ln, err
}
