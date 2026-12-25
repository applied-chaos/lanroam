package daemon

import "time"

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
