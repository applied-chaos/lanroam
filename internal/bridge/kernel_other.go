//go:build !linux && !freebsd

package bridge

import "errors"

// errNeedsLinux is a variable so callers' error checks are not flagged as always true on other OSes.
var errNeedsLinux = errors.New("the Bridge needs Linux kernel WireGuard")

func OpenKernel(string) (OSKernel, error) { return nil, errNeedsLinux }
