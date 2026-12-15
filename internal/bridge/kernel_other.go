//go:build !linux

package bridge

import "errors"

type Netlink struct{}

func NewNetlink(string) (*Netlink, error) {
	return nil, errors.New("the Bridge needs Linux kernel WireGuard")
}

func (*Netlink) Close() error              { return nil }
func (*Netlink) Current() (Current, error) { return Current{}, errors.New("unsupported") }
func (*Netlink) Apply(Action) error        { return errors.New("unsupported") }
