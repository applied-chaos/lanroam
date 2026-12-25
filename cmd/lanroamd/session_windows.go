package main

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procQuerySession = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")

// sessionUser is the account signed in to this process's Windows session, or "" when there is none, as for a
// management tool. It is not always this process's user: UAC may have been answered with another administrator's account.
func sessionUser() (string, error) {
	var id uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &id); err != nil {
		return "", err
	}
	if id == 0 {
		return "", nil // services
	}
	const userName, domainName = 5, 7
	name, err := sessionInfo(id, userName)
	if err != nil || name == "" {
		return "", err
	}
	domain, err := sessionInfo(id, domainName)
	if err != nil {
		return "", err
	}
	if domain != "" {
		name = domain + `\` + name
	}
	return name, nil
}

func sessionInfo(session, class uint32) (string, error) {
	var p *uint16
	var size uint32
	if ok, _, err := procQuerySession.Call(0, uintptr(session), uintptr(class), uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&size))); ok == 0 {
		return "", fmt.Errorf("find who is signed in: %w", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(p)))
	return windows.UTF16PtrToString(p), nil
}
