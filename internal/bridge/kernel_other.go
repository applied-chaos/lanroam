//go:build !linux

package bridge

import "errors"

// errNeedsLinux is a variable so callers' error checks are not flagged as always true on other OSes.
var errNeedsLinux = errors.New("the Bridge needs Linux kernel WireGuard")

type Netlink struct{}

func NewNetlink(string) (*Netlink, error) { return nil, errNeedsLinux }

func (*Netlink) Close() error              { return nil }
func (*Netlink) Current() (Current, error) { return Current{}, errNeedsLinux }
func (*Netlink) Apply(Action) error        { return errNeedsLinux }
