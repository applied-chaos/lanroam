package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/state"
	"github.com/applied-chaos/lanroam/internal/version"
)

// login is a device code sign-in in progress. It stays until it succeeds, fails for good or expires,
// so a dropped CLI connection can wait again.
type login struct {
	adm     *admin.Client // the Admin this login started with
	auth    admin.DeviceAuthorization
	key     string // pending record key
	expires time.Time
	waiting bool
}

// browserTTL outlasts the app's own wait for the browser.
const browserTTL = 10 * time.Minute

// browserSignIn is a browser sign-in that has not yet delivered its code.
type browserSignIn struct {
	adm     *admin.Client
	expires time.Time
}

// holdServer returns the Admin for a sign-in request and keeps the server choice locked until release.
func (d *Daemon) holdServer() (a *admin.Client, release func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.signingIn++
	return d.adm(), func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.signingIn--
	}
}

// turn is held by one sign-in request at a time. users counts its holder and those waiting for it.
type turn struct {
	held  chan struct{}
	users int
}

// takeTurn waits until no other request is redeeming what key names, so that two never save different key pairs for one
// grant. Take the turn of a nonce before that of a pending record. Do not hold d.mu.
func (d *Daemon) takeTurn(ctx context.Context, key string) (release func(), err error) {
	d.mu.Lock()
	t := d.turns[key]
	if t == nil {
		t = &turn{held: make(chan struct{}, 1)}
		d.turns[key] = t
	}
	t.users++
	d.mu.Unlock()
	leave := func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if t.users--; t.users == 0 {
			delete(d.turns, key)
		}
	}
	select {
	case t.held <- struct{}{}:
		return func() { <-t.held; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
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
	kemPriv, kemPub, err := psk.Generate()
	if err != nil {
		return state.Pending{}, err
	}
	p := state.Pending{Key: key, PrivateKey: priv, PublicKey: pub, KEMPrivate: kemPriv, KEMPublic: kemPub, Created: time.Now().UTC()}
	return p, d.store.SavePending(p)
}

func (d *Daemon) machineID() (string, error) {
	if d.cfg.MachineID != nil {
		if id := d.cfg.MachineID(); id != "" {
			return id, nil
		}
	}
	return d.store.MachineID()
}

func (d *Daemon) loginStart(ctx context.Context, in ipc.LoginRequest) (ipc.LoginStart, error) {
	mid, err := d.machineID()
	if err != nil {
		return ipc.LoginStart{}, err
	}
	a, release := d.holdServer()
	defer release()
	auth, err := a.RequestDeviceCode(ctx, in.Name, in.OS, d.cfg.Version, mid)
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
	d.pruneLogins(now)
	d.logins[id] = &login{adm: a, auth: auth, key: key, expires: now.Add(time.Duration(auth.ExpiresIn) * time.Second)}
	d.mu.Unlock()
	return ipc.LoginStart{LoginID: id, UserCode: auth.UserCode, VerificationURI: auth.VerificationURI, VerificationURIComplete: auth.VerificationURIComplete, ExpiresIn: auth.ExpiresIn}, nil
}

// pruneLogins drops sign-ins that expired unclaimed, with their pending records. Caller holds d.mu.
func (d *Daemon) pruneLogins(now time.Time) {
	for k, l := range d.logins {
		if now.After(l.expires) && !l.waiting {
			delete(d.logins, k)
			_ = d.store.DeletePending(l.key)
		}
	}
}

func (d *Daemon) loginWait(ctx context.Context, id string) (ipc.SignInPreview, error) {
	d.dropStaleConfirms(ctx)
	d.mu.Lock()
	l, ok := d.logins[id]
	if ok && l.waiting {
		d.mu.Unlock()
		return ipc.SignInPreview{}, fail(http.StatusConflict, "this login is already being waited on")
	}
	if ok {
		l.waiting = true
	}
	d.mu.Unlock()
	if !ok {
		return ipc.SignInPreview{}, fail(404, "unknown or finished login")
	}
	done := func(forget bool) {
		d.mu.Lock()
		l.waiting = false
		if forget {
			delete(d.logins, id)
		}
		d.mu.Unlock()
	}
	pv, forget, err := d.redeemCode(ctx, l)
	done(forget)
	return pv, err
}

// redeemCode polls until the code is approved, then registers the Device to await confirmation. forget is true when the login cannot succeed on a retry.
func (d *Daemon) redeemCode(ctx context.Context, l *login) (pv ipc.SignInPreview, forget bool, err error) {
	p, ok, err := d.store.GetPending(l.key)
	if err != nil {
		return pv, false, err
	}
	if !ok {
		return pv, true, fail(410, "login was lost; run login again")
	}
	var at string
	if p.RefreshToken != "" {
		if at, err = d.refreshPending(ctx, l.adm, &p); err != nil {
			return pv, false, d.translateAdminErr(err)
		}
	} else {
		tok, perr := d.pollCode(ctx, l)
		if perr != nil {
			var ae *apiErr
			return pv, errors.As(perr, &ae), perr
		}
		p.RefreshToken, p.ApproverEmail, at = tok.RefreshToken, tok.ApproverEmail, tok.AccessToken
		if err := d.store.SavePending(p); err != nil {
			return pv, false, err
		}
	}
	pv, err = d.awaitConfirm(ctx, l.adm, at, p)
	return pv, err == nil, err
}

func (d *Daemon) pollCode(ctx context.Context, l *login) (admin.Token, error) {
	interval := time.Duration(max(l.auth.Interval, 1)) * time.Second
	for {
		if err := d.cfg.Sleep(ctx, interval); err != nil {
			return admin.Token{}, err
		}
		tok, err := l.adm.ExchangeDeviceCode(ctx, l.auth.DeviceCode)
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
	mid, err := d.machineID()
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	a, release := d.holdServer()
	defer release()
	key := pendingKey("token:" + in.Token)
	done, err := d.takeTurn(ctx, key)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	defer done()
	return d.enrolWith(ctx, a, key, d.tokenErr, func(pub, kem string) (admin.Token, error) {
		return a.ExchangeEnrolmentToken(ctx, in.Token, pub, kem, in.Name, in.OS, d.cfg.Version, mid)
	})
}

// loopbackRedirect reports whether u is the loopback callback Admin accepts (RFC 8252): http, 127.0.0.1 or [::1], any port, path /callback.
func loopbackRedirect(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" || p.Path != "/callback" || p.RawQuery != "" || p.Fragment != "" || p.User != nil {
		return false
	}
	h := p.Hostname()
	return (h == "127.0.0.1" || h == "::1") && p.Port() != ""
}

func (d *Daemon) loginAuthorize(in ipc.AuthorizeRequest) (ipc.AuthorizeResponse, error) {
	if !loopbackRedirect(in.RedirectURI) {
		return ipc.AuthorizeResponse{}, fail(400, "redirect_uri must be http://127.0.0.1:PORT/callback")
	}
	mid, err := d.machineID()
	if err != nil {
		return ipc.AuthorizeResponse{}, err
	}
	q := url.Values{
		"response_type": {"code"}, "redirect_uri": {in.RedirectURI}, "code_challenge": {in.CodeChallenge}, "code_challenge_method": {"S256"},
		"state": {in.State}, "nonce": {in.Nonce}, "name": {in.Name}, "os": {in.OS}, "app_version": {version.Bare(d.cfg.Version)}, "machine_id": {mid},
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	d.pruneBrowser(now)
	a := d.adm()
	d.browser[in.Nonce] = &browserSignIn{adm: a, expires: now.Add(browserTTL)}
	return ipc.AuthorizeResponse{URL: a.AuthorizeURL(q)}, nil
}

// pruneBrowser drops expired browser sign-ins. Caller holds d.mu.
func (d *Daemon) pruneBrowser(now time.Time) {
	maps.DeleteFunc(d.browser, func(_ string, b *browserSignIn) bool { return !now.Before(b.expires) })
}

func (d *Daemon) loginCancel(nonce string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.browser, nonce)
}

// loginCode redeems the browser sign-in code and registers the Device, but stores nothing locally: the user must
// confirm the Network that approved the sign-in first (loginConfirm), or decline it (loginDecline).
func (d *Daemon) loginCode(ctx context.Context, in ipc.CodeLogin) (ipc.SignInPreview, error) {
	if !loopbackRedirect(in.RedirectURI) {
		return ipc.SignInPreview{}, fail(400, "redirect_uri must be http://127.0.0.1:PORT/callback")
	}
	d.dropStaleConfirms(ctx)
	mapErr := func(err error) error {
		if admin.IsCode(err, "invalid_grant") {
			return fail(400, "sign-in code expired or already used; sign in again")
		}
		return d.translateEnrolErr(err)
	}
	_, release := d.holdServer()
	defer release()
	nonceDone, err := d.takeTurn(ctx, "nonce:"+in.Nonce)
	if err != nil {
		return ipc.SignInPreview{}, err
	}
	defer nonceDone()
	key := pendingKey("pkce:" + in.Code)
	keyDone, err := d.takeTurn(ctx, key)
	if err != nil {
		return ipc.SignInPreview{}, err
	}
	defer keyDone()
	// Only now, as the request waited for may have finished this sign-in.
	d.mu.Lock()
	b, ok := d.browser[in.Nonce]
	ok = ok && time.Now().Before(b.expires)
	confirming := slices.ContainsFunc(slices.Collect(maps.Values(d.confirms)), func(c *awaiting) bool { return c.p.Key == key })
	d.mu.Unlock()
	if !ok {
		return ipc.SignInPreview{}, fail(410, "sign-in expired; sign in again")
	}
	if confirming {
		return ipc.SignInPreview{}, fail(http.StatusConflict, "this sign-in is already waiting to be confirmed")
	}
	// The code and verifier only ever go to the Admin whose sign-in page was opened.
	a := b.adm
	p, at, err := d.redeem(ctx, a, key, mapErr, func(string, string) (admin.Token, error) {
		tok, err := a.ExchangeAuthorizationCode(ctx, in.Code, in.CodeVerifier, in.RedirectURI)
		if err == nil && subtle.ConstantTimeCompare([]byte(tok.Nonce), []byte(in.Nonce)) != 1 {
			return admin.Token{}, fail(400, "sign-in response did not match this request; sign in again")
		}
		return tok, err
	})
	if err != nil {
		return ipc.SignInPreview{}, err
	}
	pv, err := d.awaitConfirm(ctx, a, at, p)
	if err != nil {
		return ipc.SignInPreview{}, err
	}
	d.mu.Lock()
	delete(d.browser, in.Nonce)
	d.mu.Unlock()
	return pv, nil
}

// awaitConfirm registers the Device and holds it, unstored, until the user confirms or declines.
func (d *Daemon) awaitConfirm(ctx context.Context, a *admin.Client, at string, p state.Pending) (ipc.SignInPreview, error) {
	dev, prof, err := d.registerDevice(ctx, a, at, p)
	if err != nil {
		return ipc.SignInPreview{}, err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return ipc.SignInPreview{}, err
	}
	id := hex.EncodeToString(raw)
	d.mu.Lock()
	d.confirms[id] = &awaiting{a: a, p: p, dev: dev, prof: prof, expires: time.Now().Add(confirmTTL)}
	d.mu.Unlock()
	return ipc.SignInPreview{ConfirmID: id, NetworkID: prof.Network.ID, Network: prof.Network.Name, Account: prof.AccountName, AccountID: prof.AccountID, ApproverEmail: p.ApproverEmail}, nil
}

// confirmTTL is how long a registered but unconfirmed Device waits for the user.
const confirmTTL = 10 * time.Minute

// awaiting is a sign-in that has registered a Device and waits for the user to confirm its Network.
type awaiting struct {
	a       *admin.Client
	p       state.Pending
	dev     admin.Device
	prof    admin.Profile
	expires time.Time
}

func (d *Daemon) takeConfirm(id string) (*awaiting, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, ok := d.confirms[id]
	if !ok {
		return nil, fail(404, "unknown or finished sign-in; sign in again")
	}
	delete(d.confirms, id)
	return a, nil
}

// loginConfirm stores the Device of a sign-in the user has seen and accepted.
func (d *Daemon) loginConfirm(ctx context.Context, id string) (ipc.NetworkInfo, error) {
	a, err := d.takeConfirm(id)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	if time.Now().After(a.expires) {
		d.discard(ctx, a)
		return ipc.NetworkInfo{}, fail(410, "sign-in expired; sign in again")
	}
	at, err := d.refreshPending(ctx, a.a, &a.p)
	if admin.IsCode(err, "invalid_grant") && !admin.IsSuspended(err) && !admin.IsDisabled(err) {
		if err := d.store.DeletePending(a.p.Key); err != nil {
			d.log().Warn("cannot remove pending enrolment record", "err", err)
		}
		return ipc.NetworkInfo{}, fail(410, "this sign-in has ended; sign in again")
	}
	var n ipc.NetworkInfo
	if err != nil {
		err = d.translateAdminErr(err)
	} else {
		n, err = d.storeDevice(ctx, a.a, at, a.p, a.dev, a.prof)
	}
	if err != nil {
		d.mu.Lock()
		d.confirms[id] = a
		d.mu.Unlock()
		return ipc.NetworkInfo{}, err
	}
	return n, nil
}

// loginDecline removes the Device a sign-in registered, so a refused Network keeps nothing of this machine.
func (d *Daemon) loginDecline(ctx context.Context, id string) error {
	a, err := d.takeConfirm(id)
	if err != nil {
		return err
	}
	d.discard(ctx, a)
	return nil
}

// discard revokes the registered Device and drops its pending record. Best effort: Admin cleans up unused Devices.
func (d *Daemon) discard(ctx context.Context, a *awaiting) {
	done, err := d.beginLate()
	if err != nil {
		return
	}
	defer done()
	// Detached, as the caller may have gone and nothing tries again.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotateTimeout)
	defer cancel()
	if at, err := d.rotatePending(ctx, a.a, &a.p); err == nil {
		if err := a.a.RevokeDevice(ctx, at); err != nil {
			d.log().Warn("could not revoke declined device", "device", a.dev.ID, "err", err)
		}
	}
	_ = d.store.DeletePending(a.p.Key)
}

func (d *Daemon) dropStaleConfirms(ctx context.Context) {
	now := time.Now()
	var stale []*awaiting
	d.mu.Lock()
	for id, a := range d.confirms {
		if now.After(a.expires) {
			stale = append(stale, a)
			delete(d.confirms, id)
		}
	}
	d.mu.Unlock()
	for _, a := range stale {
		d.discard(ctx, a)
	}
}

// enrolWith redeems a single-use grant through redeem and enrols the Device. The key pair is saved before the grant is
// redeemed and the pending record is resumed on a retry, so a crash or failure after the grant neither burns the
// grant for nothing nor orphans a Device in Admin. mapErr turns Admin errors from redeem into the message to show.
func (d *Daemon) enrolWith(ctx context.Context, a *admin.Client, key string, mapErr func(error) error, redeem func(pub, kem string) (admin.Token, error)) (ipc.NetworkInfo, error) {
	p, at, err := d.redeem(ctx, a, key, mapErr, redeem)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	return d.finishEnrol(ctx, a, at, p)
}

// redeem exchanges the grant for tokens, resuming the pending record on a retry. It returns the pending record and an access token.
func (d *Daemon) redeem(ctx context.Context, a *admin.Client, key string, mapErr func(error) error, redeem func(pub, kem string) (admin.Token, error)) (state.Pending, string, error) {
	p, err := d.beginPending(key)
	if err != nil {
		return p, "", err
	}
	var at string
	if p.RefreshToken != "" {
		var rerr error
		at, rerr = d.refreshPending(ctx, a, &p)
		switch {
		case rerr == nil:
		case admin.IsUnauthorized(rerr) || admin.IsCode(rerr, "invalid_grant"):
			p.RefreshToken = ""
			if err := d.store.SavePending(p); err != nil {
				return p, "", err
			}
		default:
			return p, "", d.translateAdminErr(rerr)
		}
	}
	if p.RefreshToken == "" {
		tok, err := redeem(p.PublicKey, p.KEMPublic)
		if err != nil {
			var pe *apiErr
			if errors.As(err, &pe) || admin.IsRefusal(err) {
				_ = d.store.DeletePending(p.Key) // refused outright; no Device exists
			}
			return p, "", mapErr(err)
		}
		p.RefreshToken, p.ApproverEmail, at = tok.RefreshToken, tok.ApproverEmail, tok.AccessToken
		if err := d.store.SavePending(p); err != nil {
			return p, "", err
		}
	}
	return p, at, nil
}

func (d *Daemon) tokenErr(err error) error {
	switch {
	case admin.IsCode(err, "invalid_grant"):
		return fail(400, "enrolment token is expired, used or revoked; get a new one from Admin")
	case admin.IsCode(err, "invalid_request"):
		return fail(400, "Admin rejected the enrolment request")
	}
	return d.translateEnrolErr(err)
}

func (d *Daemon) translateEnrolErr(err error) error {
	var ae *admin.Error
	if errors.As(err, &ae) && (ae.Code == "access_denied" || ae.Code == "quota_exceeded" || (ae.Code != "" && ae.Status == http.StatusForbidden)) {
		msg := ae.Description
		if msg == "" {
			msg = ae.Code
		}
		return fail(http.StatusForbidden, "Admin refused this device: %s", msg)
	}
	return d.translateAdminErr(err)
}

// refreshPending rotates the refresh token of an enrolment in flight, saving the new one before it is used.
func (d *Daemon) refreshPending(ctx context.Context, a *admin.Client, p *state.Pending) (string, error) {
	done, err := d.beginLate()
	if err != nil {
		return "", err
	}
	defer done()
	return d.rotatePending(ctx, a, p)
}

// rotatePending is refreshPending for a caller that Serve already waits for.
func (d *Daemon) rotatePending(ctx context.Context, a *admin.Client, p *state.Pending) (string, error) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotateTimeout)
	defer cancel()
	mid, err := d.machineID()
	if err != nil {
		return "", err
	}
	tok, err := a.Refresh(rctx, p.RefreshToken, mid)
	if err != nil {
		return "", err
	}
	p.RefreshToken = tok.RefreshToken
	return tok.AccessToken, d.store.SavePending(*p)
}

// registerDevice registers the key for the session and fetches the Profile. Safe to repeat.
func (d *Daemon) registerDevice(ctx context.Context, a *admin.Client, at string, p state.Pending) (admin.Device, admin.Profile, error) {
	dev, err := a.RegisterDevice(ctx, at, p.PublicKey, p.KEMPublic)
	if err != nil {
		return dev, admin.Profile{}, d.translateEnrolErr(err)
	}
	prof, err := a.Profile(ctx, at)
	if err != nil {
		return dev, prof, d.translateEnrolErr(err)
	}
	if prof.Network.ID == "" {
		return dev, prof, errors.New("profile from Admin has no network")
	}
	return dev, prof, nil
}

// finishEnrol registers the key, fetches the Profile and stores the Device. Every step is safe to repeat, and the
// pending record stays until the Device is saved.
func (d *Daemon) finishEnrol(ctx context.Context, a *admin.Client, at string, p state.Pending) (ipc.NetworkInfo, error) {
	dev, prof, err := d.registerDevice(ctx, a, at, p)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	return d.storeDevice(ctx, a, at, p, dev, prof)
}

func (d *Daemon) storeDevice(ctx context.Context, a *admin.Client, at string, p state.Pending, dev admin.Device, prof admin.Profile) (ipc.NetworkInfo, error) {
	// Submitting the secret below can sign out this machine's current install, so a connected one is refused first.
	d.mu.Lock()
	err := d.refuseConnected(prof.Network.ID, prof.Network.Name)
	d.mu.Unlock()
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	d.reportLANIP(ctx, a, at, p.PublicKey, "", p.KEMPublic)
	sp := toProfile(prof)
	if sp.UserEmail == "" {
		sp.UserEmail = dev.Owner
	}
	rec := state.Device{
		NetworkID: prof.Network.ID, NetworkName: prof.Network.Name, DeviceID: dev.ID, PrivateKey: p.PrivateKey, PublicKey: p.PublicKey,
		KEMPrivate: p.KEMPrivate, KEMPublic: p.KEMPublic, RefreshToken: p.RefreshToken, Profile: sp,
	}
	d.syncPSK(ctx, a, at, &rec, prof)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.refuseConnected(rec.NetworkID, rec.NetworkName); err != nil {
		return ipc.NetworkInfo{}, err
	}
	old, existed, err := d.store.Get(rec.NetworkID)
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	if d.active != nil && d.active.network == rec.NetworkID {
		if err := d.downLocked(ctx); err != nil {
			return ipc.NetworkInfo{}, fmt.Errorf("tear down: %w", err)
		}
	}
	if existed && old.DeviceID != rec.DeviceID && !old.Revoked {
		d.revokeReplaced(ctx, a, old)
	}
	if err := d.store.Save(rec); err != nil {
		return ipc.NetworkInfo{}, err
	}
	if err := d.store.DeletePending(p.Key); err != nil {
		d.log().Warn("cannot remove pending enrolment record", "err", err)
	}
	return d.info(rec), nil
}

// refuseConnected fails while the Network is connected, unless its sign-in has ended. Caller holds d.mu.
func (d *Daemon) refuseConnected(network, name string) error {
	if d.active != nil && d.active.network == network {
		if r, ok, err := d.store.Get(network); err != nil || (ok && r.Revoked) {
			return err
		}
		return fail(http.StatusConflict, "%s is connected; run lanroam down before logging in to it again", name)
	}
	return nil
}

// revokeReplaced removes the Device a new login replaced, so it does not keep counting against the Quota.
// Best effort, and done before the new Device is saved because it rewrites the old record. Caller holds d.mu.
func (d *Daemon) revokeReplaced(ctx context.Context, a *admin.Client, old state.Device) {
	at, err := d.accessLocked(ctx, &old)
	if err == nil {
		err = a.RevokeDevice(ctx, at)
	}
	if err != nil && !admin.IsUnauthorized(err) && !admin.IsCode(err, "invalid_grant") {
		d.log().Warn("could not revoke replaced device", "device", old.DeviceID, "err", err)
	}
}
