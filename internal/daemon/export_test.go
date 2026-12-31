package daemon

import (
	"time"

	"github.com/applied-chaos/lanroam/internal/endpoint"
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
