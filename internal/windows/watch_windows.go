package windows

import (
	"context"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// networkChanges signals each route or address change and each wake from sleep, until ctx ends.
func networkChanges(ctx context.Context) (<-chan struct{}, error) {
	raw := make(chan struct{}, 1)
	signal := func() {
		select {
		case raw <- struct{}{}:
		default:
		}
	}
	routes, err := winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { signal() })
	if err != nil {
		return nil, err
	}
	addrs, err := winipcfg.RegisterUnicastAddressChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow) { signal() })
	if err != nil {
		_ = routes.Unregister()
		return nil, err
	}
	stop, err := onResume(signal)
	if err != nil {
		_ = routes.Unregister()
		_ = addrs.Unregister()
		return nil, err
	}
	context.AfterFunc(ctx, func() {
		_ = routes.Unregister()
		_ = addrs.Unregister()
		stop()
	})
	return raw, nil
}
