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
