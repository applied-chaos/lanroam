package windows

import (
	"context"
	"sync"
	"unsafe"

	sys "golang.org/x/sys/windows"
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

const (
	eventResume      = 18 // PBT_APMRESUMEAUTOMATIC
	deviceNotifyCall = 2  // DEVICE_NOTIFY_CALLBACK
)

var (
	powrprof         = sys.NewLazySystemDLL("powrprof.dll")
	registerSuspend  = powrprof.NewProc("PowerRegisterSuspendResumeNotification")
	unregisterResume = powrprof.NewProc("PowerUnregisterSuspendResumeNotification")
)

var (
	resumed        listeners
	resumeCallback = sync.OnceValue(func() uintptr {
		return sys.NewCallback(func(id uintptr, event uint32, _ uintptr) uintptr {
			if event == eventResume {
				resumed.call(id)
			}
			return 0
		})
	})
)

// onResume calls fn after the PC wakes.
func onResume(fn func()) (stop func(), err error) {
	id, remove := resumed.add(fn)
	params := &struct{ callback, context uintptr }{resumeCallback(), id}
	var h uintptr
	if r, _, _ := registerSuspend.Call(deviceNotifyCall, uintptr(unsafe.Pointer(params)), uintptr(unsafe.Pointer(&h))); r != 0 {
		remove()
		return nil, sys.Errno(r)
	}
	return func() {
		_, _, _ = unregisterResume.Call(h)
		remove()
	}, nil
}
