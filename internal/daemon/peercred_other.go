//go:build !linux && !darwin && !windows

package daemon

import "errors"

func peerCred(int) (Cred, error) {
	return Cred{}, errors.New("peer credentials unsupported on this OS")
}
