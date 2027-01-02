package daemon

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/state"
)

// signInErr is set once Admin says the sign-in is overdue. The local clock never decides that.
func (d *Daemon) signInErr(r state.Device) error {
	if s := r.Profile.SignIn; s == nil || !s.Blocked || standing(r) != nil {
		return nil //nolint:nilerr // that error is reported instead
	}
	org := cmp.Or(r.Profile.AccountName, r.NetworkName)
	login, up := ipc.Command("login", r.NetworkName, r.NetworkID), ipc.Command("up", r.NetworkName, r.NetworkID)
	var how string
	switch {
	case !d.isLive(r.NetworkID):
		how = `Run "` + login + `", then "` + up + `".`
	case d.hold.blocking.Load():
		how = `Traffic is blocked, so the sign-in page cannot load: run "lanroam down", then "` + login + `", then "` + up + `".`
	default:
		how = `Run "` + login + `"; it reconnects by itself.`
	}
	return fail(http.StatusForbidden, "signed out of %s: sign in to reconnect. %s", org, how)
}

func (d *Daemon) recheckAfter(r state.Device) time.Duration {
	if d.updateRequiredErr(r) == nil {
		return min(d.cfg.SignInPoll, d.cfg.ProfileInterval)
	}
	return d.cfg.ProfileInterval
}

// profileStale reports that the Profile last read at read needs reading again. Past a sign-in or update deadline that
// Admin has not yet enforced, its clock may be behind ours, so it is read at the deadline and then at doubling intervals.
func (d *Daemon) profileStale(r state.Device, read time.Time) bool {
	age := time.Since(read)
	if age >= d.cfg.ProfileInterval {
		return true
	}
	var due []time.Time
	if s := r.Profile.SignIn; s != nil && !s.Blocked {
		due = append(due, s.DueAt)
	}
	if u := r.Profile.UpdateRequired.For(d.cfg.Version); u != nil && !u.Blocked {
		due = append(due, u.Deadline)
	}
	return slices.ContainsFunc(due, func(at time.Time) bool {
		return !time.Now().Before(at) && (read.Before(at) || age >= max(d.cfg.SignInPoll, read.Sub(at)))
	})
}

func (d *Daemon) warnOncePerDeadline(ctx context.Context) {
	warned := map[string]time.Time{}
	t := time.NewTicker(d.cfg.HealthInterval)
	defer t.Stop()
	for {
		devs, _ := d.store.List() // status reports a store that cannot be read
		for _, r := range devs {
			s := r.Profile.SignIn
			if r.Revoked || s == nil || !s.Soon(time.Now()) || warned[r.NetworkID].Equal(s.DueAt) {
				continue
			}
			warned[r.NetworkID] = s.DueAt
			d.log().Warn("sign in again to stay connected", "network", r.NetworkName, "due", s.DueAt.Local().Format(time.RFC3339), "run", ipc.Command("login", r.NetworkName, r.NetworkID))
		}
		go d.dropStaleConfirms(ctx) // not spawned: Admin may be slow, and the teardown must not wait for it
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
