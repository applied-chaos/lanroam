package windows

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dnsforward"
)

// New returns the production backend.
func New() *Backend {
	return &Backend{
		System: winSystem{}, NewPlane: NewPlane, Sleep: clock.Sleep, Now: time.Now, Forward: forward,
		After: func(d time.Duration, f func()) { time.AfterFunc(d, f) },
	}
}

func forward(at []netip.AddrPort, n *dnsforward.Network) (Forwarder, error) {
	s, err := dnsforward.Start(at, n)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// NewPlane opens the TAP adapter; Start runs the loops.
func NewPlane(cfg PlaneConfig) (Plane, error) {
	t, err := openTAP(cfg.Adapter)
	if err != nil {
		return nil, err
	}
	return NewPlaneOn(cfg, t, conn.NewDefaultBind(), nil)
}

// Watch reports the physical network now and after each change to it, until ctx ends.
func Watch(ctx context.Context) <-chan daemon.Underlay {
	raw, err := networkChanges(ctx)
	if err != nil {
		slog.Warn("cannot watch for network changes", "err", err)
	}
	return daemon.Debounce(ctx, raw, func() daemon.Underlay { return CurrentUnderlay(ctx) })
}

// CurrentUnderlay is the physical network with the preferred default route, or zero while offline.
func CurrentUnderlay(context.Context) daemon.Underlay { return UnderlayOf(winSystem{}) }
