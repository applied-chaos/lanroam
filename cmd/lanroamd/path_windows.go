package main

import (
	"errors"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const machineEnv = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

func samePath(a, b string) bool {
	clean := func(s string) string { return strings.TrimRight(strings.Trim(strings.TrimSpace(s), `"`), `\`) }
	return strings.EqualFold(clean(a), clean(b))
}

func withPath(path, dir string) string {
	if slices.ContainsFunc(strings.Split(path, ";"), func(e string) bool { return samePath(e, dir) }) {
		return path
	}
	if path == "" || strings.HasSuffix(path, ";") {
		return path + dir
	}
	return path + ";" + dir
}

func withoutPath(path, dir string) string {
	return strings.Join(slices.DeleteFunc(strings.Split(path, ";"), func(e string) bool { return samePath(e, dir) }), ";")
}

// editMachinePath changes the PATH of every user, keeping variables such as %SystemRoot% in it unexpanded.
func editMachinePath(edit func(path string) string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnv, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	old, kind, err := k.GetStringValue("Path")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	path := edit(old)
	if path == old {
		return nil
	}
	if kind == registry.SZ {
		err = k.SetStringValue("Path", path)
	} else {
		err = k.SetExpandStringValue("Path", path)
	}
	if err != nil {
		return err
	}
	announceEnvironment()
	return nil
}

var procSendMessageTimeout = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")

// announceEnvironment lets Explorer pass the new PATH to programs it starts from now on.
func announceEnvironment() {
	name, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	const broadcast, settingChange, abortIfHung, waitMillis = 0xffff, 0x001a, 2, 1000
	_, _, _ = procSendMessageTimeout.Call(broadcast, settingChange, 0, uintptr(unsafe.Pointer(name)), abortIfHung, waitMillis, 0)
}
