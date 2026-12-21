//go:build !linux && !freebsd

package bridge

import "context"

type DHCPWatcher struct{}

func NewDHCPWatcher(string, *DHCPLedger) (*DHCPWatcher, error) { return nil, errUnsupportedOS }

func (*DHCPWatcher) Run(context.Context) {}
func (*DHCPWatcher) Close()              {}
