package dnsforward

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

// exclusive stops another program sharing our address, which Windows otherwise allows, and answering in our place.
func exclusive(_, _ string, c syscall.RawConn) error {
	const exclusiveAddrUse = ^windows.SO_REUSEADDR
	var inner error
	err := c.Control(func(fd uintptr) {
		inner = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, exclusiveAddrUse, 1)
	})
	return errors.Join(err, inner)
}

func inUse(err error) bool {
	// Windows says "access denied" when the holder claimed the port exclusively.
	return errors.Is(err, windows.WSAEADDRINUSE) || errors.Is(err, windows.WSAEACCES)
}

func clientFault(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.WSAENETRESET) || errors.Is(err, windows.WSAEMSGSIZE)
}
