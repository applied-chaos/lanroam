package daemon

import (
	"log"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/state"
)

// rekeyLocked moves r, its journal and last Network to the IDs prof names. Only a failed write of the moved record is
// returned; the rest converges on the next refresh or restart. Caller holds d.mu.
func (d *Daemon) rekeyLocked(r *state.Device, prof admin.Profile) error {
	if prof.Device != nil && prof.Device.ID != "" {
		r.DeviceID = prof.Device.ID
	}
	to, from := prof.Network.ID, r.NetworkID
	if to != "" && to != from {
		if _, taken, err := d.store.Get(to); err != nil || taken {
			if taken {
				log.Printf("%s: Admin names this Network %s, which another Device holds; keeping %s", r.NetworkName, to, from)
			}
			return err
		}
		moved := *r
		moved.NetworkID, moved.PreviousNetworkID = to, from
		if err := d.store.Save(moved); err != nil {
			return err
		}
		*r = moved
		log.Printf("%s: Admin renamed the Network %s to %s", r.NetworkName, from, to)
		d.followRekey(from, to)
	}
	if r.PreviousNetworkID != "" {
		if err := finishRekey(d.store, d.journal, r); err != nil {
			log.Printf("%s: finishing the move to %s: %v", r.NetworkName, r.NetworkID, err)
		}
	}
	return nil
}

// followRekey points in-memory state at the new ID. A connected session is stopped first, so nothing more is
// journalled under the old ID; supervise rebuilds it.
func (d *Daemon) followRekey(from, to string) {
	if a := d.active; a != nil && a.network == from {
		d.sess.Store(nil)
		if a.sess != nil {
			a.sess.Close()
			a.sess = nil
		}
		a.network = to
		d.live.Store(&to)
		if d.isRestoring(from) {
			d.restoring.Store(&to)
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

// finishRekeys completes moves a crash interrupted.
func finishRekeys(st *state.Store, j *journal.Journal) error {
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
