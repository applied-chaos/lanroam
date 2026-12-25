//go:build !windows

package dnsforward

import (
	"errors"
	"syscall"
)

func exclusive(_, _ string, _ syscall.RawConn) error { return nil }

func inUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }

func clientFault(error) bool { return false }
