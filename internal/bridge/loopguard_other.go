//go:build !linux && !freebsd

package bridge

import "context"

func (*LoopGuard) Run(context.Context) error { return errUnsupportedOS }
