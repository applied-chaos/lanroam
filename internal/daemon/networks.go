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
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/version"
	"github.com/applied-chaos/lanroam/internal/vxlan"
)

func toProfile(p admin.Profile) state.Profile {
	out := state.Profile{AccountID: p.AccountID, AccountName: p.AccountName, Endpoint: p.Endpoint, BridgePublicKey: p.BridgePublicKey, BridgeKEMPublicKey: p.BridgeKEMPublicKey, DeviceAddress: p.DeviceAddress, BridgeAddress: p.BridgeAddress, MTU: p.MTU, Keepalive: p.Keepalive,
		RouteMode: cmp.Or(p.RouteMode, plan.Full), Routes: p.Routes, LocalIPv6: cmp.Or(p.LocalIPv6, plan.BlockIPv6), MinClientVersion: p.MinClientVersion, RecommendedClientVersion: p.RecommendedClientVersion}
	if p.User != nil {
		out.UserName, out.UserEmail = p.User.Name, p.User.Email
	}
	return out
}

// mergeProfile replaces the cached Profile while preserving previously learned User identity when an Admin omits it.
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
	live := d.isLive(r.NetworkID)
	reconnecting := d.isReconnecting(r.NetworkID)
	rt := routingOf(r)
	n := ipc.NetworkInfo{
		NetworkID: r.NetworkID, Network: r.NetworkName, Account: r.Profile.AccountName, AccountID: r.Profile.AccountID, DeviceID: r.DeviceID, Address: r.Profile.DeviceAddress,
		Connected: live && !reconnecting && !d.connecting(r.NetworkID), Reconnecting: reconnecting, Degraded: !live && len(d.journal.PendingFor(r.NetworkID)) > 0,
		Mode: rt.Mode, Routes: rt.Routes, LocalIPv6: rt.LocalIPv6, Revoked: r.Revoked, Suspended: r.Suspended,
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
	if v := d.sess.Load(); n.Connected && v != nil && v.network == r.NetworkID {
		n.LANIPv4, n.LANIPv6, n.MACAddress = v.h.Lease, v.h.IPv6, vxlan.MAC(r.MACSeed).String()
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
	return n
}

func (d *Daemon) connecting(network string) bool {
	p := d.phase.Load()
	return p != nil && p.network == network
}

func (d *Daemon) isLive(network string) bool {
	id := d.live.Load()
	return id != nil && *id == network
}

func (d *Daemon) isReconnecting(network string) bool {
	id := d.reconnecting.Load()
	return id != nil && *id == network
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

const rotateTimeout = 30 * time.Second

// access rotates the refresh token, persisting the new one before use, and returns an access token (caller holds d.mu).
// Detached from ctx so a dropped reply never leaves the old rotated token on disk to be reused and revoke the sign-in.
func (d *Daemon) access(ctx context.Context, r *state.Device) (string, error) {
	rt := r.RefreshToken
	if t, ok := d.unsaved[r.NetworkID]; ok {
		rt = t
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotateTimeout)
	defer cancel()
	// The network may have changed since the last call, leaving pooled connections with a dead source address.
	d.adm().CloseIdle()
	tok, err := d.adm().Refresh(rctx, rt)
	if err != nil {
		switch {
		case admin.IsSuspended(err):
			r.Suspended, r.Revoked = true, false
			if serr := d.store.Save(*r); serr != nil {
				return "", serr
			}
		case admin.IsUnauthorized(err) || admin.IsCode(err, "invalid_grant"):
			r.Revoked, r.Suspended = true, false
			delete(d.unsaved, r.NetworkID)
			if serr := d.store.Save(*r); serr != nil {
				return "", serr
			}
		}
		return "", err
	}
	r.RefreshToken, r.Revoked, r.Suspended = tok.RefreshToken, false, false
	if err := d.saveRotated(*r); err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

// saveRotated retries the save of a Device after rotation. If the disk stays unwritable the new token is kept in
// memory, so the next call still has the only live copy, and the error says so.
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
	at, err := d.access(ctx, &r)
	if err != nil {
		if admin.IsSuspended(err) {
			return ipc.NetworkInfo{}, errSuspended()
		}
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	prof, err := d.adm().Profile(ctx, at)
	if err != nil {
		switch {
		case admin.IsSuspended(err):
			r.Suspended, r.Revoked = true, false
			if serr := d.store.Save(r); serr != nil {
				return ipc.NetworkInfo{}, serr
			}
			return ipc.NetworkInfo{}, errSuspended()
		case admin.IsUnauthorized(err):
			r.Revoked, r.Suspended = true, false
			if serr := d.store.Save(r); serr != nil {
				return ipc.NetworkInfo{}, serr
			}
			return ipc.NetworkInfo{}, errRevoked(r)
		}
		return ipc.NetworkInfo{}, d.adminErr(err)
	}
	if err := d.rekeyLocked(&r, prof); err != nil {
		return ipc.NetworkInfo{}, err
	}
	r.Profile = mergeProfile(r.Profile, prof)
	r.Suspended, r.Revoked = false, false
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
		at, err := d.access(ctx, &r)
		switch {
		case err == nil:
			// 401 means Admin already dropped the Device; 403/suspended refuses client calls until Admin clears it.
			if err := d.adm().RevokeDevice(ctx, at); err != nil && !admin.IsUnauthorized(err) && !admin.IsSuspended(err) {
				return err
			}
		case admin.IsUnauthorized(err) || admin.IsCode(err, "invalid_grant") || admin.IsSuspended(err):
		default:
			return err
		}
	}
	delete(d.unsaved, r.NetworkID)
	return d.store.Delete(r.NetworkID)
}

// adminErr turns Admin's 426 into a clear "update required" and remembers the versions it named.
func (d *Daemon) adminErr(err error) error {
	e, ok := admin.IsUpdateRequired(err)
	if !ok {
		return err
	}
	d.vmu.Lock()
	d.seenMin, d.seenRec = e.MinClientVersion, e.RecommendedClientVersion
	d.vmu.Unlock()
	return fail(http.StatusUpgradeRequired, "update required: this is lanroam %s and Admin needs %s or newer", version.Bare(d.cfg.Version), e.MinClientVersion)
}

// status builds the daemon Status snapshot from the stored Devices.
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

// fillUser picks the signed-in User's name and email, preferring the connected Network.
func (d *Daemon) fillUser(st *ipc.Status, recs []state.Device) {
	for _, r := range recs {
		if d.isLive(r.NetworkID) {
			st.UserName, st.UserEmail = r.Profile.UserName, r.Profile.UserEmail
			break
		}
	}
	for _, r := range recs {
		if st.UserName == "" {
			st.UserName = r.Profile.UserName
		}
		if st.UserEmail == "" {
			st.UserEmail = r.Profile.UserEmail
		}
		if st.UserName != "" && st.UserEmail != "" {
			break
		}
	}
}

// fillVersions fills in what Admin wants from the cached Profiles and the last 426.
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
	}
	st.MinVersion, st.RecommendedVersion = min, rec
	gated := version.Valid(d.cfg.Version) // dev builds are never gated
	st.UpdateRequired = gated && min != "" && version.Compare(d.cfg.Version, min) < 0
	st.UpdateAvailable = gated && rec != "" && version.Compare(d.cfg.Version, rec) < 0
}
