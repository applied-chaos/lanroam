package daemon

import (
	"context"
	"time"

	"github.com/applied-chaos/lanroam/internal/endpoint"
	"github.com/applied-chaos/lanroam/internal/ipc"
)

// SetSystemLookup replaces the system resolver. Call it before connecting.
func (d *Daemon) SetSystemLookup(l endpoint.Lookup) { d.hold.system = l }

func (d *Daemon) ExpireSignIns() {
	d.mu.Lock()
	defer d.mu.Unlock()
	past := time.Now().Add(-time.Second)
	for _, b := range d.browser {
		b.expires = past
	}
	for _, a := range d.confirms {
		a.expires = past
	}
}

// LockHold keeps the block from starting or ending until the returned function is called.
func (d *Daemon) LockHold() (unlock func()) {
	d.hold.mu.Lock()
	return d.hold.mu.Unlock
}

// Restore starts a restore as an Admin change does, and waits for what it started.
func (d *Daemon) Restore() {
	d.spawn(d.restore)
	d.bg.Wait()
}

func (d *Daemon) Up(ctx context.Context, ref string) (ipc.NetworkInfo, error) { return d.up(ctx, ref) }

func (d *Daemon) SignInRequests() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.signingIn
}

// SignInWaiting reports a sign-in request waiting for its turn.
func (d *Daemon) SignInWaiting() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, t := range d.turns {
		if t.users > 1 {
			return true
		}
	}
	return false
}

func (d *Daemon) LoginDecline(ctx context.Context, id string) error { return d.loginDecline(ctx, id) }

// RestoreWhileDisconnecting starts a restore that has to wait for a disconnect which is already under way.
func (d *Daemon) RestoreWhileDisconnecting(ctx context.Context) {
	d.mu.Lock()
	d.spawn(d.restore)
	time.Sleep(50 * time.Millisecond) // for restore to reach the lock
	_ = d.store.ClearLast()
	_ = d.downLocked(ctx)
	d.mu.Unlock()
	time.Sleep(50 * time.Millisecond) // for it to connect
}
