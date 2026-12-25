package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/private"
	adapter "github.com/applied-chaos/lanroam/internal/windows"
)

const serviceName = "lanroamd"

// install is safe to repeat: it installs, repairs and upgrades alike.
func install(member string, session bool) error {
	if err := elevated(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = realPath(exe); err != nil {
		return err
	}
	if err := onlyAdminsCanReplace(exe); err != nil {
		return err
	}
	inf, err := driverPackage(filepath.Join(filepath.Dir(exe), "driver"))
	if err != nil {
		return err
	}
	cli, err := cliDir(exe)
	if err != nil {
		return err
	}
	dir, err := dataDir()
	if err != nil {
		return err
	}
	if err := private.Dir(dir); err != nil {
		return err
	}
	if err := addGroup(daemon.Group); err != nil {
		return fmt.Errorf("create the %s group: %w", daemon.Group, err)
	}
	if session && member == "" {
		if member, err = sessionUser(); err != nil {
			return err
		}
		if member == "" {
			fmt.Printf("Nobody is signed in here, so no one was added to the %s group.\n", daemon.Group)
		}
	}
	if member != "" {
		if err := addMember(daemon.Group, member); err != nil {
			return fmt.Errorf("add %s to the %s group: %w", member, daemon.Group, err)
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := openOrCreate(m, exe)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if err := stopService(s); err != nil {
		return err
	}
	restart, err := adapter.InstallAdapter(inf)
	if err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("start the service: %w", err)
	}
	if err := waitFor(s, svc.Running); err != nil {
		return fmt.Errorf("the service did not start; see %s: %w", filepath.Join(dir, "logs"), err)
	}
	if cli != "" {
		if err := editMachinePath(func(p string) string { return withPath(p, cli) }); err != nil {
			return fmt.Errorf("add the lanroam command to PATH: %w", err)
		}
	}
	fmt.Println("The LANRoam service is installed and running.")
	if restart {
		return errRestart
	}
	return nil
}

// cliDir is the folder the installer puts the lanroam command in, or "" when it did not. Every user will run what is
// in it, so it must be as safe as the service.
func cliDir(exe string) (string, error) {
	cli, err := realPath(filepath.Join(filepath.Dir(filepath.Dir(exe)), "cli", "lanroam.exe"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return filepath.Dir(cli), onlyAdminsCanReplace(cli)
}

// stop is safe to repeat and when nothing is installed.
func stop() error {
	if err := elevated(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return stopService(s)
}

func serviceConfig(exe string) mgr.Config {
	return mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		BinaryPathName:   quoted(exe),
		ServiceStartName: "LocalSystem",
		DisplayName:      "LANRoam",
		Description:      "Connects this computer to your home network.",
	}
}

// quoted always quotes: Windows would try C:\Program.exe first for an unquoted path under Program Files.
func quoted(exe string) string { return `"` + exe + `"` }

// failuresForgottenAfter must exceed the longest restart delay, or a daemon that crashes on start would never slow down.
const failuresForgottenAfter = 10 * time.Minute

// restarts begins at once, since a crash in Full mode leaves the PC without DNS. Windows repeats the last one for ever.
func restarts() []mgr.RecoveryAction {
	var as []mgr.RecoveryAction
	for _, d := range []time.Duration{0, 5 * time.Second, 15 * time.Second, time.Minute} {
		as = append(as, mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: d})
	}
	return as
}

func openOrCreate(m *mgr.Mgr, exe string) (*mgr.Service, error) {
	c := serviceConfig(exe)
	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		s, err = m.CreateService(serviceName, exe, c)
	}
	if errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return nil, errors.New("the old service is still being removed; close any Services window and try again")
	}
	if err != nil {
		return nil, err
	}
	err = errors.Join(
		s.UpdateConfig(c),
		s.SetRecoveryActions(restarts(), uint32(failuresForgottenAfter.Seconds())),
		s.SetRecoveryActionsOnNonCrashFailures(true),
	)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// uninstall is safe to repeat. State stays unless purge is set, so a reinstall keeps the machine's sign-ins.
func uninstall(purge bool) error {
	if err := elevated(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(serviceName)
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
	case err != nil:
		return err
	default:
		err = stopService(s)
		if err == nil {
			err = s.Delete()
		}
		_ = s.Close()
		if err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return fmt.Errorf("remove the service: %w", err)
		}
	}
	// Only now: the stopping service undid its routes and addresses, which needs the adapter.
	if err := adapter.RemoveAdapter(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = realPath(exe); err != nil {
		return err
	}
	cli := filepath.Join(filepath.Dir(filepath.Dir(exe)), "cli")
	if err := editMachinePath(func(p string) string { return withoutPath(p, cli) }); err != nil {
		return fmt.Errorf("remove the lanroam command from PATH: %w", err)
	}
	if purge {
		dir, err := dataDir()
		if err != nil {
			return err
		}
		if err := errors.Join(os.RemoveAll(dir), removeGroup(daemon.Group)); err != nil {
			return err
		}
	}
	fmt.Println("The LANRoam service is removed.")
	return nil
}

func stopService(s *mgr.Service) error {
	if _, err := s.Control(svc.Stop); err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return nil
		}
		// It may be starting or already stopping; waiting settles both.
		if !errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
			return fmt.Errorf("stop the service: %w", err)
		}
	}
	if err := waitFor(s, svc.Stopped); err != nil {
		return fmt.Errorf("stop the service: %w", err)
	}
	return nil
}

func waitFor(s *mgr.Service, want svc.State) error {
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			return fmt.Errorf("it stopped with exit code %d", st.Win32ExitCode)
		}
		if time.Now().After(deadline) {
			return errors.New("timed out")
		}
	}
}

// realPath resolves links and junctions.
func realPath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = windows.CloseHandle(h) }()
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	final := strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
	if strings.HasPrefix(final, `UNC\`) {
		return "", fmt.Errorf("%s is on a network share", path)
	}
	return final, nil
}

const (
	replaceRights = windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL | fileDeleteChild
	writeRights   = replaceRights | windows.GENERIC_WRITE | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA
	fileDeleteChild = 0x40
)

// trustedInstaller owns Program Files.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// driverPackage returns the .inf file of the driver package in dir, whose parts must all be safe to install.
func driverPackage(dir string) (inf string, err error) {
	for _, name := range []string{"tap0901.cat", "tap0901.sys", "OemVista.inf"} {
		if inf, err = realPath(filepath.Join(dir, name)); err != nil {
			return "", fmt.Errorf("the network driver is missing: %w", err)
		}
		if err := onlyAdminsCanReplace(inf); err != nil {
			return "", err
		}
	}
	return inf, nil
}

// onlyAdminsCanReplace refuses a file an ordinary user could swap for their own, since SYSTEM or Windows will run it.
func onlyAdminsCanReplace(path string, alsoTrusted ...string) error {
	return installedSafely(errors.Join(onlyAdminsCan(writeRights, path, alsoTrusted...), onlyAdminsCanChange(filepath.Dir(path), alsoTrusted...)))
}

// onlyAdminsCanChange refuses a folder an ordinary user could add to, or swap for their own.
func onlyAdminsCanChange(dir string, alsoTrusted ...string) error {
	err := onlyAdminsCan(writeRights, dir, alsoTrusted...)
	for err == nil && filepath.Dir(dir) != dir {
		dir = filepath.Dir(dir)
		err = onlyAdminsCan(replaceRights, dir, alsoTrusted...)
	}
	return err
}

func installedSafely(err error) error {
	if err != nil {
		return fmt.Errorf("lanroamd must be installed where only administrators can write, such as Program Files: %w", err)
	}
	return nil
}

// checkFolder is what the installer asks before it runs anything already in its folder. The caller's account is trusted
// too, because an elevated installer may own the folder it has just made.
func checkFolder(dir string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	self := user.User.Sid.String()
	if dir, err = realPath(dir); err != nil {
		return err
	}
	if err := installedSafely(onlyAdminsCanChange(dir, self)); err != nil {
		return err
	}
	for _, name := range []string{"install", `install\lanroamd.exe`, "uninstall.exe"} {
		path, err := realPath(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := onlyAdminsCanReplace(path, self); err != nil {
			return err
		}
	}
	return nil
}

func onlyAdminsCan(rights windows.ACCESS_MASK, path string, alsoTrusted ...string) error {
	trusted := append([]string{"S-1-5-18", "S-1-5-32-544", trustedInstaller}, alsoTrusted...)
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("check %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !slices.Contains(trusted, owner.String()) {
		return fmt.Errorf("%s belongs to %s", path, owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return fmt.Errorf("everyone can write to %s", path)
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("%s has an access entry of an unknown kind", path)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if ace.Mask&rights != 0 && !slices.Contains(trusted, sid) {
			return fmt.Errorf("%s can write to %s", sid, path)
		}
	}
	return nil
}

var (
	netapi                 = windows.NewLazySystemDLL("netapi32.dll")
	procLocalGroupAdd      = netapi.NewProc("NetLocalGroupAdd")
	procLocalGroupDel      = netapi.NewProc("NetLocalGroupDel")
	procLocalGroupAddMembs = netapi.NewProc("NetLocalGroupAddMembers")
)

const nerrGroupNotFound = windows.Errno(2220)

// netCall runs a NetLocalGroup function and treats the listed results as success.
//
//go:uintptrescapes
func netCall(p *windows.LazyProc, ok []windows.Errno, args ...uintptr) error {
	r, _, _ := p.Call(args...)
	if e := windows.Errno(r); e != 0 && !slices.Contains(ok, e) {
		return e
	}
	return nil
}

func addGroup(name string) error {
	type info struct{ name, comment *uint16 }
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	c, err := windows.UTF16PtrFromString("May control the LANRoam service")
	if err != nil {
		return err
	}
	return netCall(procLocalGroupAdd, []windows.Errno{windows.ERROR_ALIAS_EXISTS, 2223}, 0, 1, uintptr(unsafe.Pointer(&info{n, c})), 0)
}

func addMember(group, member string) error {
	sid, err := windows.StringToSid(member)
	if err != nil {
		sid, _, _, err = windows.LookupSID("", member)
	}
	if err != nil {
		return err
	}
	g, err := windows.UTF16PtrFromString(group)
	if err != nil {
		return err
	}
	info := struct{ sid *windows.SID }{sid}
	return netCall(procLocalGroupAddMembs, []windows.Errno{windows.ERROR_MEMBER_IN_ALIAS}, 0, uintptr(unsafe.Pointer(g)), 0, uintptr(unsafe.Pointer(&info)), 1)
}

func removeGroup(name string) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	return netCall(procLocalGroupDel, []windows.Errno{windows.ERROR_NO_SUCH_ALIAS, nerrGroupNotFound}, 0, uintptr(unsafe.Pointer(n)))
}
