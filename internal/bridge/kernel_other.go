//go:build !linux && !freebsd

package bridge

import "errors"

// errUnsupportedOS is a variable so callers' error checks are not flagged as always true on other OSes.
var errUnsupportedOS = errors.New("the Bridge needs Linux or FreeBSD")

func OpenKernel(string) (OSKernel, error) { return nil, errUnsupportedOS }
