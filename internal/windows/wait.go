package windows

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/applied-chaos/lanroam/internal/clock"
)

const macWait = 5 * time.Second

// waitForMAC waits for the adapter to restart with its new MAC address.
func waitForMAC(ctx context.Context, back func() bool) error {
	for end := time.Now().Add(macWait); !back(); {
		if !time.Now().Before(end) {
			return errors.New("the network adapter did not come back with its new MAC address")
		}
		if err := clock.Sleep(ctx, 100*time.Millisecond); err != nil {
			return err
		}
	}
	return nil
}

// listeners share one callback given to Windows, which Go can never free. Each is known to it by a number. The zero value is
// ready.
type listeners struct {
	mu   sync.Mutex
	last uintptr
	fns  map[uintptr]func()
}

func (l *listeners) add(fn func()) (id uintptr, remove func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fns == nil {
		l.fns = map[uintptr]func(){}
	}
	l.last++
	id = l.last
	l.fns[id] = fn
	return id, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.fns, id)
	}
}

func (l *listeners) call(id uintptr) {
	l.mu.Lock()
	fn := l.fns[id]
	l.mu.Unlock()
	if fn != nil {
		fn()
	}
}
