package daemon

import (
	"context"
	"time"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/state"
)

// syncPSK makes the Device's preshared key current: it makes an ML-KEM key if the Device has none, and encapsulates
// to the Bridge's key when there is no key yet, either Bridge key changed, Admin lost the ciphertext, or the key is
// 30 days old. Failures are logged and the key already held keeps working; the caller saves r.
func (d *Daemon) syncPSK(ctx context.Context, a *admin.Client, at string, r *state.Device, prof admin.Profile) {
	if r.KEMPrivate == "" {
		priv, pub, err := psk.Generate()
		if err != nil {
			d.log().Warn("cannot generate ML-KEM key", "network", r.NetworkName, "err", err)
			return
		}
		r.KEMPrivate, r.KEMPublic = priv, pub
		if err := d.store.Save(*r); err != nil {
			d.log().Warn("cannot save ML-KEM key", "network", r.NetworkName, "err", err)
			r.KEMPrivate, r.KEMPublic = "", ""
			return
		}
		if _, err := a.RegisterDevice(ctx, at, r.PublicKey, r.KEMPublic); err != nil {
			d.log().Warn("cannot register ML-KEM key", "network", r.NetworkName, "err", err)
			return
		}
	}
	now := time.Now().UTC()
	if !r.PSK.Due(prof.BridgeKEMPublicKey, r.Profile.BridgePublicKey, prof.PSK, now) {
		return
	}
	if err := d.rotatePSK(ctx, a, at, r, prof.BridgeKEMPublicKey, now); err != nil {
		d.log().Warn("cannot make new preshared key", "network", r.NetworkName, "err", err)
	}
}

func (d *Daemon) rotatePSK(ctx context.Context, a *admin.Client, at string, r *state.Device, bridgeKEM string, now time.Time) error {
	dev, err := state.ParseKey(r.PublicKey)
	if err != nil {
		return err
	}
	bridge, err := state.ParseKey(r.Profile.BridgePublicKey)
	if err != nil {
		return err
	}
	ct, key, err := psk.Encapsulate(bridgeKEM, psk.Peers{Device: dev, Bridge: bridge})
	if err != nil {
		return err
	}
	pctx, cancel := context.WithTimeout(ctx, profileTimeout)
	defer cancel()
	err = a.SubmitPSK(pctx, at, bridgeKEM, ct)
	if admin.IsCode(err, "not_registered") || admin.IsCode(err, "no_kem_key") {
		if _, err = a.RegisterDevice(pctx, at, r.PublicKey, r.KEMPublic); err == nil {
			err = a.SubmitPSK(pctx, at, bridgeKEM, ct)
		}
	}
	if err != nil {
		return err // the next Profile refresh retries; a stale Bridge key is fixed by that refresh
	}
	// saved only after Admin has the ciphertext, so a crash in between leaves Admin's copy unmatched and re-made
	r.PSK = r.PSK.Rotated(bridgeKEM, r.Profile.BridgePublicKey, ct, key, now)
	return nil
}
