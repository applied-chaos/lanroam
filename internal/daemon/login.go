package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/state"
)

// login is a device code sign-in in progress. It stays until it succeeds, fails for good or expires,
// so a dropped CLI connection can wait again.
type login struct {
	auth    admin.DeviceAuthorization
	key     string // pending record key
	expires time.Time
	waiting bool
}

// pendingKey names the grant being redeemed, so a retry finds the key pair it already generated.
func pendingKey(grant string) string {
	h := sha256.Sum256([]byte(grant))
	return hex.EncodeToString(h[:16])
}

// beginPending loads the enrolment in flight for key, or saves a fresh key pair before the grant is redeemed.
func (d *Daemon) beginPending(key string) (state.Pending, error) {
	if p, ok, err := d.store.GetPending(key); err != nil || ok {
		return p, err
	}
	priv, pub, err := newKeypair()
	if err != nil {
		return state.Pending{}, err
	}
	p := state.Pending{Key: key, PrivateKey: priv, PublicKey: pub, Created: time.Now().UTC()}
	return p, d.store.SavePending(p)
}

func (d *Daemon) loginStart(ctx context.Context, in ipc.LoginRequest) (ipc.LoginStart, error) {
	mid, err := d.store.MachineID()
	if err != nil {
		return ipc.LoginStart{}, err
	}
	auth, err := d.admin.RequestDeviceCode(ctx, in.Name, in.OS, d.cfg.Version, mid)
	if err != nil {
		return ipc.LoginStart{}, err
	}
	key := pendingKey("code:" + auth.DeviceCode)
	if _, err := d.beginPending(key); err != nil {
		return ipc.LoginStart{}, err
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return ipc.LoginStart{}, err
	}
	id := hex.EncodeToString(b)
	now := time.Now()
	d.mu.Lock()
	for k, l := range d.logins {
		if now.After(l.expires) && !l.waiting {
			delete(d.logins, k)
			_ = d.store.DeletePending(l.key)
		}
	}
	d.logins[id] = &login{auth: auth, key: key, expires: now.Add(time.Duration(auth.ExpiresIn) * time.Second)}
	d.mu.Unlock()
	return ipc.LoginStart{LoginID: id, UserCode: auth.UserCode, VerificationURI: auth.VerificationURI, VerificationURIComplete: auth.VerificationURIComplete, ExpiresIn: auth.ExpiresIn}, nil
}

func (d *Daemon) loginWait(ctx context.Context, id string) (ipc.NetworkInfo, error) {
	d.mu.Lock()
	l, ok := d.logins[id]
	if ok && l.waiting {
		d.mu.Unlock()
		return ipc.NetworkInfo{}, fail(http.StatusConflict, "this login is already being waited on")
	}
	if ok {
		l.waiting = true
	}
	d.mu.Unlock()
	if !ok {
		return ipc.NetworkInfo{}, fail(404, "unknown or finished login")
	}
	done := func(forget bool) {
		d.mu.Lock()
		l.waiting = false
		if forget {
			delete(d.logins, id)
		}
		d.mu.Unlock()
	}
	info, forget, err := d.redeemCode(ctx, l)
	done(forget)
	return info, err
}

// redeemCode polls until the code is approved, then enrols. forget is true when the login cannot succeed on a retry.
func (d *Daemon) redeemCode(ctx context.Context, l *login) (info ipc.NetworkInfo, forget bool, err error) {
	p, ok, err := d.store.GetPending(l.key)
	if err != nil {
		return info, false, err
	}
	if !ok {
		return info, true, fail(410, "login was lost; run login again")
	}
	var at string
	if p.RefreshToken != "" {
		if at, err = d.refreshPending(ctx, &p); err != nil {
			return info, false, d.adminErr(err)
		}
	} else {
		tok, perr := d.pollCode(ctx, l)
		if perr != nil {
			var ae *apiErr
			return info, errors.As(perr, &ae), perr
		}
		p.RefreshToken, at = tok.RefreshToken, tok.AccessToken
		if err := d.store.SavePending(p); err != nil {
			return info, false, err
		}
	}
	info, err = d.finishEnrol(ctx, at, p)
	return info, err == nil, err
}

func (d *Daemon) pollCode(ctx context.Context, l *login) (admin.Token, error) {
	interval := time.Duration(max(l.auth.Interval, 1)) * time.Second
	for {
		if err := d.cfg.Sleep(ctx, interval); err != nil {
			return admin.Token{}, err
		}
		tok, err := d.admin.ExchangeDeviceCode(ctx, l.auth.DeviceCode)
		if err == nil {
			return tok, nil
		}
		switch {
		case admin.IsCode(err, "authorization_pending"):
		case admin.IsCode(err, "slow_down"):
			interval += 5 * time.Second
		case admin.IsCode(err, "access_denied"):
			_ = d.store.DeletePending(l.key)
			return admin.Token{}, fail(403, "sign-in denied")
		case admin.IsCode(err, "expired_token"):
			_ = d.store.DeletePending(l.key)
			return admin.Token{}, fail(410, "code expired; run login again")
		default:
			return admin.Token{}, err
		}
	}
}

func (d *Daemon) loginToken(ctx context.Context, in ipc.TokenLogin) (ipc.NetworkInfo, error) {
	mid, err := d.store.MachineID()
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	p, err := d.beginPending(pendingKey("token:" + in.Token))
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	var at string
	if p.RefreshToken != "" {
		rerr := error(nil)
		at, rerr = d.refreshPending(ctx, &p)
		switch {
		case rerr == nil:
		case admin.IsUnauthorized(rerr) || admin.IsCode(rerr, "invalid_grant"):
			p.RefreshToken = ""
			if err := d.store.SavePending(p); err != nil {
				return ipc.NetworkInfo{}, err
			}
		default:
			return ipc.NetworkInfo{}, d.adminErr(rerr)
		}
	}
	if p.RefreshToken == "" {
		tok, err := d.admin.ExchangeEnrolmentToken(ctx, in.Token, p.PublicKey, in.Name, in.OS, d.cfg.Version, mid)
		if err != nil {
			var ae *admin.Error
			if errors.As(err, &ae) && ae.Status < 500 {
				_ = d.store.DeletePending(p.Key) // Admin refused outright; no Device exists
			}
			return ipc.NetworkInfo{}, d.tokenErr(err)
		}
		p.RefreshToken, at = tok.RefreshToken, tok.AccessToken
		if err := d.store.SavePending(p); err != nil {
			return ipc.NetworkInfo{}, err
		}
	}
	return d.finishEnrol(ctx, at, p)
}

func (d *Daemon) tokenErr(err error) error {
	switch {
	case admin.IsCode(err, "invalid_grant"):
		return fail(400, "enrolment token is expired, used or revoked; get a new one from Admin")
	case admin.IsCode(err, "invalid_request"):
		return fail(400, "Admin rejected the enrolment request")
	}
	return d.enrolErr(err)
}

// enrolErr gives Quota refusals a clear message and passes the rest through adminErr.
func (d *Daemon) enrolErr(err error) error {
	var ae *admin.Error
	if errors.As(err, &ae) && (ae.Code == "access_denied" || ae.Code == "quota_exceeded" || ae.Status == http.StatusForbidden) {
		msg := ae.Description
		if msg == "" {
			msg = ae.Code
		}
		return fail(http.StatusForbidden, "Admin refused this Device: %s", msg)
	}
	return d.adminErr(err)
}

// refreshPending rotates the refresh token of an enrolment in flight, saving the new one before it is used.
func (d *Daemon) refreshPending(ctx context.Context, p *state.Pending) (string, error) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotateTimeout)
	defer cancel()
	tok, err := d.admin.Refresh(rctx, p.RefreshToken)
	if err != nil {
		return "", err
	}
	p.RefreshToken = tok.RefreshToken
	return tok.AccessToken, d.store.SavePending(*p)
}

// finishEnrol registers the key for the session, fetches the Profile and stores the Device. Every step is safe
// to repeat, and the pending record stays until the Device is saved.
func (d *Daemon) finishEnrol(ctx context.Context, at string, p state.Pending) (ipc.NetworkInfo, error) {
	dev, err := d.admin.RegisterDevice(ctx, at, p.PublicKey)
	if err != nil {
		return ipc.NetworkInfo{}, d.enrolErr(err)
	}
	prof, err := d.admin.Profile(ctx, at)
	if err != nil {
		return ipc.NetworkInfo{}, d.enrolErr(err)
	}
	if prof.Network.ID == "" {
		return ipc.NetworkInfo{}, errors.New("admin returned a Profile without a network")
	}
	rec := state.Device{
		NetworkID: prof.Network.ID, NetworkName: prof.Network.Name, DeviceID: dev.ID, PrivateKey: p.PrivateKey, PublicKey: p.PublicKey,
		RefreshToken: p.RefreshToken, Profile: toProfile(prof),
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.active != nil && d.active.network == rec.NetworkID {
		return ipc.NetworkInfo{}, fail(http.StatusConflict, "%s is connected; run lanroam down before logging in to it again", rec.NetworkName)
	}
	old, existed, err := d.store.Get(rec.NetworkID)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	if existed && old.DeviceID != rec.DeviceID && !old.Revoked {
		d.revokeReplaced(ctx, old)
	}
	if err := d.store.Save(rec); err != nil {
		return ipc.NetworkInfo{}, err
	}
	if err := d.store.DeletePending(p.Key); err != nil {
		log.Printf("enrol: removing pending record: %v", err)
	}
	return d.info(rec), nil
}

// revokeReplaced removes the Device a new login replaced, so it does not keep counting against the Quota.
// Best effort, and done before the new Device is saved because it rewrites the old record. Caller holds d.mu.
func (d *Daemon) revokeReplaced(ctx context.Context, old state.Device) {
	at, err := d.access(ctx, &old)
	if err == nil {
		err = d.admin.RevokeDevice(ctx, at)
	}
	if err != nil && !admin.IsUnauthorized(err) && !admin.IsCode(err, "invalid_grant") {
		log.Printf("enrol: could not revoke the replaced Device %s: %v", old.DeviceID, err)
	}
}
