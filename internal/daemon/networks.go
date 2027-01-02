package daemon

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/signin"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/version"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

func toProfile(p admin.Profile) state.Profile {
	out := state.Profile{AccountID: p.AccountID, AccountName: p.AccountName, Endpoint: p.Endpoint, BridgePublicKey: p.BridgePublicKey, BridgeKEMPublicKey: p.BridgeKEMPublicKey, DeviceAddress: p.DeviceAddress, BridgeAddress: p.BridgeAddress, MTU: p.MTU, Keepalive: p.Keepalive,
		RouteMode: cmp.Or(p.RouteMode, plan.Full), Routes: p.Routes, LocalIPv6: cmp.Or(p.LocalIPv6, plan.BlockIPv6), BlockReconnecting: p.BlockReconnecting, BlockLocalLAN: p.LocalLANAccess != nil && !*p.LocalLANAccess, LANIPv4Prefixes: p.LANIPv4Prefixes, ManagedSettings: p.ManagedSettings, MinClientVersion: p.MinClientVersion, RecommendedClientVersion: p.RecommendedClientVersion, UpdateRequired: p.UpdateRequired, SignIn: p.SignIn}
	if p.User != nil {
		out.UserName, out.UserEmail = p.User.Name, p.User.Email
	}
	return out
}

func mergeProfile(cur state.Profile, p admin.Profile) state.Profile {
	out := toProfile(p)
	if p.User == nil {
		out.UserName, out.UserEmail = cur.UserName, cur.UserEmail
	} else if out.UserEmail == "" {
		out.UserEmail = cur.UserEmail
	}
	return out
}

func (d *Daemon) info(r state.Device) ipc.NetworkInfo {
	var view liveView
	if v := d.live.Load(); v != nil && v.network == r.NetworkID {
		view = *v
	}
	live, reconnecting := view.network != "", view.reconnecting
	rt := routingOf(r)
	n := ipc.NetworkInfo{
		NetworkID: r.NetworkID, Network: r.NetworkName, Account: r.Profile.AccountName, AccountID: r.Profile.AccountID, DeviceID: r.DeviceID, Address: r.Profile.DeviceAddress,
		Connected: live && !reconnecting && !d.connecting(r.NetworkID), Reconnecting: reconnecting, TrafficBlocked: live && d.hold.blocking.Load(), Degraded: !live && len(d.journal.PendingFor(r.NetworkID)) > 0,
		Mode: rt.Mode, Routes: rt.Routes, LocalIPv6: rt.LocalIPv6, BlockReconnecting: rt.BlockReconnecting, Revoked: r.Revoked, Suspended: r.Suspended, Disabled: r.Disabled,
		ManagedSettings: r.Profile.ManagedSettings, LocalLANBlocked: rt.BlockLocalLAN && rt.Mode == plan.Full,
	}
	if p := d.phase.Load(); p != nil && p.network == r.NetworkID {
		n.ConnectPhase = p.step
	}
	if e := d.lastErr.Load(); e != nil && e.network == r.NetworkID && !n.Connected {
		n.LastError = e.msg
		if !e.next.IsZero() {
			n.NextAttempt = e.next.UTC().Format(time.RFC3339)
		}
	}
	if v := view.sess; n.Connected && v != nil {
		n.RefusedDomain, n.LocalLANBlocked = v.h.RefusedDomain, v.lanBlocked
		n.LANIPv4, n.LANIPv6, n.MACAddress = v.h.Lease, v.h.IPv6, vxlan.MAC(r.MACSeed).String()
		n.LocalDNS, n.DNSContested = v.h.LocalDNS, v.h.DNSContested
		if v.h.Latency != nil {
			ms := max(0, int(v.h.Latency.Round(time.Millisecond)/time.Millisecond))
			n.LatencyMS = &ms
		}
		for _, ro := range v.h.Routes {
			via := ro.Via.Interface
			if ro.Via.Gateway.IsValid() {
				via = ro.Via.Gateway.String()
			}
			n.ActiveRoutes = append(n.ActiveRoutes, ipc.ActiveRoute{Dest: ro.Dest.String(), Via: via})
		}
		for _, p := range v.h.PendingRoutes {
			n.ActiveRoutes = append(n.ActiveRoutes, ipc.ActiveRoute{Dest: p.String(), Pending: true})
		}
	}
	n.UpdateRequired = r.Profile.UpdateRequired.For(d.cfg.Version)
	if s := r.Profile.SignIn; s != nil {
		out := *s
		out.URL, out.DueSoon = signin.SafeURL(*d.server.Load(), s.URL), s.Soon(time.Now())
		n.SignIn = &out
	}
	if err := d.droppedErr(r); err != nil && !r.Revoked {
		n.Connected, n.Reconnecting, n.LastError, n.NextAttempt = false, false, err.Error(), ""
		n.ConnectsAgain = live
	}
	return n
}

// droppedErr is why the Bridge no longer serves a Device that stays enrolled, nil when it does.
func (d *Daemon) droppedErr(r state.Device) error {
	if err := d.updateRequiredErr(r); err != nil {
		return err
	}
	return d.signInErr(r)
}

func (d *Daemon) updateRequiredErr(r state.Device) error {
	u := r.Profile.UpdateRequired.For(d.cfg.Version)
	if u == nil || !u.Blocked {
		return nil
	}
	how := ipc.HowToUpdate
	if d.isLive(r.NetworkID) && d.hold.blocking.Load() {
		how = `Traffic is blocked: run "lanroam down" before downloading the update. ` + how
	}
	return fail(http.StatusUpgradeRequired, "update required: this is lanroam %s and %s needs %s or newer. %s", version.Bare(d.cfg.Version), r.NetworkName, version.Bare(u.MinimumVersion), how)
}

func (d *Daemon) connecting(network string) bool {
	p := d.phase.Load()
	return p != nil && p.network == network
}

func (d *Daemon) isLive(network string) bool {
	v := d.live.Load()
	return v != nil && v.network == network
}

func (d *Daemon) networks() ([]ipc.NetworkInfo, error) {
	recs, err := d.store.List()
	if err != nil {
		return nil, err
	}
	out := make([]ipc.NetworkInfo, 0, len(recs))
	for _, r := range recs {
		out = append(out, d.info(r))
	}
	return out, nil
}

func (d *Daemon) resolve(ref string) (state.Device, error) {
	recs, err := d.store.List()
	if err != nil {
		return state.Device{}, err
	}
	var hits []state.Device
	for _, r := range recs {
		if strings.EqualFold(r.NetworkID, ref) || strings.EqualFold(r.NetworkName, ref) {
			hits = append(hits, r)
		}
	}
	switch len(hits) {
	case 0:
		return state.Device{}, fail(404, "no such network: %s", ref)
	case 1:
		return hits[0], nil
	}
	accts := make([]string, len(hits))
	for i, r := range hits {
		accts[i] = fmt.Sprintf("%s in %s", r.NetworkID, cmp.Or(r.Profile.AccountName, "an unknown account"))
	}
	return state.Device{}, fail(409, "network name %q is ambiguous (%s); use its ID", ref, strings.Join(accts, ", "))
}

// refused records on r why Admin turned the Device away, and returns that for the user. It is nil for any other error.
func refused(r *state.Device, err error) error {
	switch {
	case admin.IsDisabled(err):
		accepted(r)
		r.Disabled = true
		return errDisabled()
	case admin.IsSuspended(err):
		accepted(r)
		r.Suspended = true
		return errSuspended()
	case admin.IsUnauthorized(err) || admin.IsCode(err, "invalid_grant"):
		accepted(r)
		r.Revoked = true
		return errRevoked(*r)
	}
	return nil
}

func accepted(r *state.Device) { r.Revoked, r.Suspended, r.Disabled = false, false, false }

// standing is why Admin last turned the Device away for now, nil when it did not.
func standing(r state.Device) error {
	switch {
	case r.Disabled:
		return errDisabled()
	case r.Suspended:
		return errSuspended()
	}
	return nil
}

// refusedCall is refused for a call made with an access token. A 401 there does not say why, so it asks with the refresh
// token, which does. Caller holds d.mu.
func (d *Daemon) refusedCall(ctx context.Context, r *state.Device, err error) error {
	if admin.IsUnauthorized(err) {
		if _, terr := d.accessLocked(ctx, r); terr != nil {
			return refused(r, terr)
		}
		return nil
	}
	rerr := refused(r, err)
	if rerr != nil {
		if serr := d.store.Save(*r); serr != nil {
			return serr
		}
	}
	return rerr
}

const rotateTimeout = 30 * time.Second

// Detached from ctx so a dropped reply never leaves the old rotated token on disk to be reused and revoke the sign-in.
func (d *Daemon) accessLocked(ctx context.Context, r *state.Device) (string, error) {
	rt := r.RefreshToken
	if t, ok := d.unsaved[r.NetworkID]; ok {
		rt = t
	}
	// The network may have changed since the last call, leaving pooled connections with a dead source address.
	d.adm().CloseIdle()
	mid, err := d.machineID()
	if err != nil {
		return "", err
	}
	tok, err := d.rotate(ctx, *r, rt, mid)
	if err != nil {
		if refused(r, err) != nil {
			if r.Revoked {
				delete(d.unsaved, r.NetworkID)
			}
			if serr := d.store.Save(*r); serr != nil {
				return "", serr
			}
		}
		return "", err
	}
	r.RefreshToken = tok.RefreshToken
	accepted(r)
	if err := d.saveRotated(*r); err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

// rotate exchanges the refresh token rt. Once the daemon is stopping it gives the caller, and so d.mu, back after
// lateGrace; a token that still arrives is then saved here.
func (d *Daemon) rotate(ctx context.Context, r state.Device, rt, machine string) (admin.Token, error) {
	done, err := d.beginLate()
	if err != nil {
		return admin.Token{}, err
	}
	type answer struct {
		tok admin.Token
		err error
	}
	answered, abandoned := make(chan answer), make(chan struct{})
	a := d.adm()
	go func() {
		defer done()
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotateTimeout)
		defer cancel()
		tok, err := a.Refresh(rctx, rt, machine)
		select {
		case answered <- answer{tok, err}:
		case <-abandoned:
			if err == nil {
				d.saveLate(r, tok.RefreshToken)
			}
		}
	}()
	select {
	case got := <-answered:
		return got.tok, got.err
	case <-d.life.Done():
	}
	select {
	case got := <-answered:
		return got.tok, got.err
	case <-time.After(lateGrace):
		close(abandoned)
		return admin.Token{}, errStopping()
	}
}

// saveLate saves a token that arrived after its caller gave up, unless another Device took the Network's place.
func (d *Daemon) saveLate(r state.Device, token string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cur, ok, err := d.store.Get(r.NetworkID)
	if err == nil && (!ok || cur.DeviceID != r.DeviceID) {
		return
	}
	if err == nil {
		cur.RefreshToken = token
		err = d.saveRotated(cur)
	}
	if err != nil {
		d.log().Error("lost the new sign-in token while stopping", "network", r.NetworkName, "err", err)
	}
}

func (d *Daemon) saveRotated(r state.Device) error {
	var err error
	for i := range 3 {
		if err = d.store.Save(r); err == nil {
			delete(d.unsaved, r.NetworkID)
			return nil
		}
		time.Sleep(time.Duration(i+1) * 50 * time.Millisecond)
	}
	d.unsaved[r.NetworkID] = r.RefreshToken
	return fmt.Errorf("could not save the new sign-in token (%w); it is held in memory, so restarting lanroamd now means logging in again", err)
}

func (d *Daemon) refresh(ctx context.Context, ref string) (ipc.NetworkInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, err := d.resolve(ref)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	at, err := d.accessLocked(ctx, &r)
	if err != nil {
		if rerr := refused(&r, err); rerr != nil {
			return ipc.NetworkInfo{}, rerr
		}
		return ipc.NetworkInfo{}, d.translateAdminErr(err)
	}
	prof, err := d.adm().Profile(ctx, at)
	if err != nil {
		if rerr := d.refusedCall(ctx, &r, err); rerr != nil {
			return ipc.NetworkInfo{}, rerr
		}
		return ipc.NetworkInfo{}, d.translateAdminErr(err)
	}
	if err := d.rekeyLocked(&r, prof); err != nil {
		return ipc.NetworkInfo{}, err
	}
	r.Profile = mergeProfile(r.Profile, prof)
	accepted(&r)
	r = d.uploadPendingRouting(ctx, at, r)
	d.syncPSK(ctx, d.adm(), at, &r, prof)
	if err := d.store.Save(r); err != nil {
		return ipc.NetworkInfo{}, err
	}
	return d.info(r), nil
}

func (d *Daemon) logout(ctx context.Context, ref string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, err := d.resolve(ref)
	if err != nil {
		return err
	}
	if last, _ := d.store.Last(); last == r.NetworkID {
		if err := d.store.ClearLast(); err != nil {
			return err
		}
	}
	if d.active != nil && d.active.network == r.NetworkID {
		if err := d.downLocked(ctx); err != nil {
			return fmt.Errorf("tear down: %w", err)
		}
	}
	if err := d.journal.ReplayFor(r.NetworkID, d.undoer(ctx)); err != nil {
		return fmt.Errorf("tear down: %w", err)
	}
	if !r.Revoked {
		at, err := d.accessLocked(ctx, &r)
		switch {
		case err == nil:
			// 401 means Admin already dropped the Device; 403/suspended refuses client calls until Admin clears it.
			if err := d.adm().RevokeDevice(ctx, at); err != nil && !admin.IsUnauthorized(err) && !admin.IsSuspended(err) {
				return err
			}
		case admin.IsUnauthorized(err) || admin.IsCode(err, "invalid_grant") || admin.IsSuspended(err) || admin.IsDisabled(err):
		default:
			return err
		}
	}
	delete(d.unsaved, r.NetworkID)
	return d.store.Delete(r.NetworkID)
}

func (d *Daemon) translateAdminErr(err error) error {
	e, ok := admin.IsUpdateRequired(err)
	if !ok {
		return err
	}
	d.vmu.Lock()
	d.seenMin, d.seenRec = e.MinClientVersion, e.RecommendedClientVersion
	d.vmu.Unlock()
	return fail(http.StatusUpgradeRequired, "update required: this is lanroam %s and Admin needs %s or newer", version.Bare(d.cfg.Version), e.MinClientVersion)
}

func (d *Daemon) status() (ipc.Status, error) {
	recs, err := d.store.List()
	if err != nil {
		return ipc.Status{}, err
	}
	ns := make([]ipc.NetworkInfo, 0, len(recs))
	for _, r := range recs {
		ns = append(ns, d.info(r))
	}
	st := ipc.Status{Version: d.cfg.Version, Networks: ns, Server: *d.server.Load()}
	d.fillVersions(&st, recs)
	d.fillUser(&st, recs)
	return st, nil
}

func (d *Daemon) checkUpdate(ctx context.Context) (ipc.Status, error) {
	ctx, cancel := context.WithTimeout(ctx, profileTimeout)
	defer cancel()
	a := d.adm()
	rec, err := a.RecommendedVersion(ctx)
	if err != nil {
		return ipc.Status{}, fmt.Errorf("could not check for updates: %w", err)
	}
	d.vmu.Lock()
	if d.adm() == a { // else the server changed meanwhile
		d.seenRec = rec
	}
	d.vmu.Unlock()
	return d.status()
}

func (d *Daemon) fillUser(st *ipc.Status, recs []state.Device) {
	var picked *state.Device
	for i := range recs {
		r := &recs[i]
		if d.isLive(r.NetworkID) && (r.Profile.UserEmail != "" || r.Profile.UserName != "") {
			picked = r
			break
		}
	}
	if picked == nil {
		for i := range recs {
			r := &recs[i]
			if r.Profile.UserEmail != "" || r.Profile.UserName != "" {
				picked = r
				break
			}
		}
	}
	if picked == nil {
		return
	}
	st.UserName, st.UserEmail = picked.Profile.UserName, picked.Profile.UserEmail
	if st.UserName == "" && st.UserEmail != "" {
		for _, r := range recs {
			if r.Profile.UserName != "" && strings.EqualFold(r.Profile.UserEmail, st.UserEmail) {
				st.UserName = r.Profile.UserName
				break
			}
		}
	}
}

func (d *Daemon) fillVersions(st *ipc.Status, recs []state.Device) {
	d.vmu.Lock()
	min, rec := d.seenMin, d.seenRec
	d.vmu.Unlock()
	for _, r := range recs {
		if version.Compare(r.Profile.MinClientVersion, min) > 0 || min == "" {
			min = r.Profile.MinClientVersion
		}
		if version.Compare(r.Profile.RecommendedClientVersion, rec) > 0 || rec == "" {
			rec = r.Profile.RecommendedClientVersion
		}
		// An Account's minimum is in neither of Admin's versions, so offer it as an update too.
		if u := r.Profile.UpdateRequired.For(d.cfg.Version); u != nil && (version.Compare(u.MinimumVersion, rec) > 0 || rec == "") {
			rec = u.MinimumVersion
		}
	}
	st.MinVersion, st.RecommendedVersion = min, rec
	isReleaseBuild := version.Valid(d.cfg.Version)
	st.UpdateRequired = isReleaseBuild && min != "" && version.Compare(d.cfg.Version, min) < 0
	st.UpdateAvailable = isReleaseBuild && rec != "" && version.Compare(d.cfg.Version, rec) < 0
}
