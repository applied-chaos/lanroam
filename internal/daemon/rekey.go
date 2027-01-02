package daemon

import (
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/state"
)

// rekeyLocked moves r, its journal and last Network to the IDs prof names. Errors before the moved record is saved
// are returned; later steps converge on the next refresh or restart.
func (d *Daemon) rekeyLocked(r *state.Device, prof admin.Profile) error {
	if prof.Device != nil && prof.Device.ID != "" {
		r.DeviceID = prof.Device.ID
	}
	to, from := prof.Network.ID, r.NetworkID
	if to != "" && to != from {
		if _, taken, err := d.store.Get(to); err != nil || taken {
			if taken {
				d.log().Warn("Admin network ID already held by another device; keeping existing ID", "network", r.NetworkName, "admin_id", to, "local_id", from)
			}
			return err
		}
		moved := *r
		moved.NetworkID, moved.PreviousNetworkID = to, from
		if err := d.store.Save(moved); err != nil {
			return err
		}
		*r = moved
		d.closeRekeyed(from)
		_ = d.journal.Rename(from, to) // finishRekey repeats it and reports the error
		d.followRekey(from, to)
		d.log().Info("Admin renamed network ID", "network", r.NetworkName, "from", from, "to", to)
	}
	if r.PreviousNetworkID != "" {
		if err := finishRekey(d.store, d.journal, r); err != nil {
			d.log().Warn("cannot finish network ID move", "network", r.NetworkName, "to", r.NetworkID, "err", err)
		}
	}
	return nil
}

// closeRekeyed stops a connected session so nothing more is journalled under the old ID.
func (d *Daemon) closeRekeyed(from string) {
	if a := d.active; a != nil && a.network == from {
		d.sess.Store(nil)
		if a.sess != nil {
			a.sess.Close()
			a.sess = nil
		}
	}
}

// followRekey moves what is held in memory to the new ID, and has supervise rebuild the session closeRekeyed stopped.
func (d *Daemon) followRekey(from, to string) {
	if a := d.active; a != nil && a.network == from {
		a.network = to
		a.failures, a.retryAt = 0, time.Time{}
		a.checkNow()
		d.live.Store(&to)
		if d.isReconnecting(from) {
			d.reconnecting.Store(&to)
		}
	}
	if e := d.lastErr.Load(); e != nil && e.network == from {
		d.lastErr.Store(nil)
	}
	if t, ok := d.unsaved[from]; ok {
		d.unsaved[to] = t
		delete(d.unsaved, from)
	}
}

// finishRekey completes a move whose new record is saved: each step is safe to repeat after a crash.
func finishRekey(st *state.Store, j *journal.Journal, r *state.Device) error {
	from := r.PreviousNetworkID
	if err := j.Rename(from, r.NetworkID); err != nil {
		return err
	}
	last, err := st.Last()
	if err != nil {
		return err
	}
	if last == from {
		if err := st.SetLast(r.NetworkID); err != nil {
			return err
		}
	}
	if err := st.Delete(from); err != nil {
		return err
	}
	r.PreviousNetworkID = ""
	return st.Save(*r)
}

func finishInterruptedRekeys(st *state.Store, j *journal.Journal) error {
	recs, err := st.List()
	if err != nil {
		return err
	}
	for _, r := range recs {
		if r.PreviousNetworkID == "" {
			continue
		}
		if err := finishRekey(st, j, &r); err != nil {
			return err
		}
	}
	return nil
}
