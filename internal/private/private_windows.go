// Package private creates files and folders that only the service and administrators can open.
package private

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	systemSID = "S-1-5-18"
	adminsSID = "S-1-5-32-544"
)

// Self is who this process runs as.
type Self struct {
	SID string
	// Trusted is true for SYSTEM and elevated administrators.
	Trusted bool
}

// Current returns this process's identity.
func Current() (Self, error) {
	t := windows.GetCurrentProcessToken()
	u, err := t.GetTokenUser()
	if err != nil {
		return Self{}, err
	}
	sid := u.User.Sid.String()
	return Self{SID: sid, Trusted: sid == systemSID || t.IsElevated()}, nil
}

// Owner is the owner to stamp on new objects: SYSTEM, Administrators, or the user of an unelevated process.
func (s Self) Owner() string {
	switch {
	case s.SID == systemSID:
		return systemSID
	case s.Trusted:
		return adminsSID
	}
	return s.SID
}

// TrustsOwner reports whether an object owned by sid was made by someone at least as privileged as this process.
func (s Self) TrustsOwner(sid string) bool {
	return sid == systemSID || sid == adminsSID || (!s.Trusted && sid == s.SID)
}

func (s Self) allowed() []string {
	if s.Trusted {
		return []string{systemSID, adminsSID}
	}
	// Without this an unelevated daemon could not read its own state.
	return []string{systemSID, adminsSID, s.SID}
}

func (s Self) descriptor(dir bool, sids []string) (*windows.SECURITY_DESCRIPTOR, error) {
	flags := ""
	if dir {
		flags = "OICI"
	}
	var b strings.Builder
	b.WriteString("O:" + s.Owner() + "D:P")
	for _, sid := range sids {
		fmt.Fprintf(&b, "(A;%s;FA;;;%s)", flags, sid)
	}
	return windows.SecurityDescriptorFromString(b.String())
}

func attributes(dir bool) (*windows.SecurityAttributes, Self, error) {
	self, err := Current()
	if err != nil {
		return nil, self, err
	}
	sd, err := self.descriptor(dir, self.allowed())
	if err != nil {
		return nil, self, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, self, nil
}

// Create makes a new file for writing, private from the moment it exists.
func Create(path string) (*os.File, error) {
	sa, _, err := attributes(false)
	if err != nil {
		return nil, err
	}
	return create(path, sa, windows.CREATE_NEW)
}

// WriteFile writes a file for the user running this process, who can still open it when no longer elevated.
func WriteFile(path string, data []byte) error {
	self, err := Current()
	if err != nil {
		return err
	}
	sd, err := self.descriptor(false, []string{systemSID, adminsSID, self.SID})
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	f, err := create(path, sa, windows.CREATE_ALWAYS)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

func create(path string, sa *windows.SecurityAttributes, disposition uint32) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ, sa,
		disposition, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// Dir makes path a private folder. A folder someone less privileged made may hold planted files, so it is moved
// aside and never adopted.
func Dir(path string) error {
	sa, self, err := attributes(true)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	for range 3 {
		err = windows.CreateDirectory(p, sa)
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			break
		}
		var ok bool
		if ok, err = adopt(path, self, sa.SecurityDescriptor); ok || err != nil {
			break
		}
		aside := path + ".untrusted-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		if err = os.Rename(path, aside); err != nil {
			return fmt.Errorf("%s was made by another user and cannot be moved aside: %w", path, err)
		}
		err = fmt.Errorf("%s keeps being recreated by another user", path)
	}
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// adopt tightens an existing folder with a trusted owner. It works on one handle, so the folder cannot be swapped.
func adopt(path string, self Self, sd *windows.SECURITY_DESCRIPTOR) (bool, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return false, err
	}
	const want, mask = windows.FILE_ATTRIBUTE_DIRECTORY, windows.FILE_ATTRIBUTE_DIRECTORY | windows.FILE_ATTRIBUTE_REPARSE_POINT
	if fi.FileAttributes&mask != want {
		return false, nil
	}
	owner, err := OwnerOf(h, windows.SE_FILE_OBJECT)
	if err != nil || !self.TrustsOwner(owner) {
		return false, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, err
	}
	return true, windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// OwnerOf returns the owner SID of an open object.
func OwnerOf(h windows.Handle, kind windows.SE_OBJECT_TYPE) (string, error) {
	sd, err := windows.GetSecurityInfo(h, kind, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	o, _, err := sd.Owner()
	if err != nil {
		return "", err
	}
	return o.String(), nil
}

// Check returns an error when anyone but SYSTEM, administrators and an unelevated process's own user can open path.
func Check(path string) error {
	self, err := Current()
	if err != nil {
		return err
	}
	return check(path, self, self.allowed())
}

// CheckOwn is Check for a file WriteFile made: the user running this process may also open it.
func CheckOwn(path string) error {
	self, err := Current()
	if err != nil {
		return err
	}
	return check(path, self, []string{systemSID, adminsSID, self.SID})
}

func check(path string, self Self, allowed []string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	o, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !self.TrustsOwner(o.String()) {
		return fmt.Errorf("%s is owned by %s", path, o)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return fmt.Errorf("%s is open to everyone", path)
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !slices.Contains(allowed, sid) {
			return fmt.Errorf("%s has an entry for %s: %s", path, sid, sd)
		}
	}
	return nil
}
