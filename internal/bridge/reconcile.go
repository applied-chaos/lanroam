package bridge

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ErrPFDisabled means the links are set up but pf, which hands them their traffic on FreeBSD, is turned off.
var ErrPFDisabled = errors.New(`pf is disabled, so the tunnels carry no traffic: clear "Disable all packet filtering" in the OPNsense firewall settings, or run pfctl -e`)

// check returns the actions still needed, refusing if the host bridge is missing.
func check(k Kernel, cfg Config, d Desired) (acts []Action, blocked error, err error) {
	cur, err := k.Current()
	if err != nil {
		return nil, nil, err
	}
	if !cur.HostBridge {
		return nil, nil, fmt.Errorf("host bridge %q does not exist: create it and add the LAN NIC before starting the Bridge", cfg.HostBridge)
	}
	if cur.Dialled, err = loadDialled(cfg.DataDir); err != nil {
		return nil, nil, err
	}
	if cur.PFDisabled {
		blocked = ErrPFDisabled
	}
	return Plan(cfg, d, cur), blocked, nil
}

// Health errors unless the kernel already matches the desired state.
func Health(k Kernel, cfg Config, d Desired) error {
	acts, blocked, err := check(k, cfg, d)
	if err != nil {
		return err
	}
	if len(acts) > 0 {
		return errors.Join(blocked, fmt.Errorf("kernel state differs from desired: %d pending actions, first %T", len(acts), acts[0]))
	}
	return blocked
}

// RemoveStalePeers removes the peers d does not list and returns how many went. Run it before any step that can fail
// for another reason, so a revoked Device is always disconnected.
func RemoveStalePeers(k Kernel, d Desired) (int, error) {
	keys, err := k.Peers()
	if err != nil {
		return 0, fmt.Errorf("listing peers: %w", err)
	}
	removed := 0
	var errs []error
	for _, key := range keys {
		if slices.ContainsFunc(d.Peers, func(p Peer) bool { return p.Key == key }) {
			continue
		}
		if err := k.Apply(RemovePeer{key}); err != nil {
			errs = append(errs, fmt.Errorf("removing peer %s: %w", key, err))
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// Forget deletes the saved desired state, then removes every peer. That order means a restart part way through finds no
// saved state, so RemoveUnsavedPeers finishes the job.
func Forget(k Kernel, dir string) error {
	deleteErr := deleteDesired(dir)
	_, removeErr := RemoveStalePeers(k, Desired{})
	return errors.Join(deleteErr, removeErr)
}

// RemoveUnsavedPeers removes every peer if dir has no saved desired state. A state that cannot be read keeps them.
func RemoveUnsavedPeers(k Kernel, dir string) error {
	if _, err := os.Stat(filepath.Join(dir, cacheFile)); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, err := RemoveStalePeers(k, Desired{})
	return err
}

// Reconcile applies Plan and returns the actions taken (none when converged). It applies them with pf disabled too, so
// the links work once it is on, but then returns ErrPFDisabled.
func Reconcile(k Kernel, cfg Config, d Desired) ([]Action, error) {
	for _, p := range d.Peers {
		if _, dials := p.Link.(BridgeLink); dials && p.PSK == (wgtypes.Key{}) {
			return nil, errors.New("refusing to connect to the Bridge without a preshared key")
		}
	}
	acts, blocked, err := check(k, cfg, d)
	if err != nil {
		return nil, err
	}
	for _, a := range acts {
		if err := k.Apply(a); err != nil {
			return acts, fmt.Errorf("apply %T: %w", a, err)
		}
		if p, ok := a.(SetPeer); ok && p.Endpoint.IsValid() {
			if err := saveDialled(cfg.DataDir, p.Endpoint); err != nil {
				return acts, err
			}
		}
	}
	return acts, blocked
}
