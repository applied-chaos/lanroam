package bridge

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func unauthorized(r *http.Request) *http.Response {
	return &http.Response{StatusCode: http.StatusUnauthorized, Request: r, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`{"code":"unauthorized","message":"sign in required"}`))}
}

func revokedAdmin(cfg *SyncConfig) {
	cfg.AdminURL = "unreachable:"
	cfg.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return unauthorized(r), nil
	})}
}

func failRemoval(a Action) error {
	if _, ok := a.(RemovePeer); ok {
		return errInjected
	}
	return nil
}

func TestRevokedBridgeStaysUpUntilItsPeersAreGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, k := newApplySyncer(t, revokedAdmin)
		dev := newDevice(t)
		s.applyState(bridgeState(t, dev))
		k.set(nil, failRemoval)
		done := make(chan error, 1)
		go func() { done <- s.Run(t.Context()) }()
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Run = %v with a peer still connected", err)
		default:
		}
		if _, err := LoadCachedDesired(s.cfg.DataDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("saved state: %v, want it deleted before the peers", err)
		}
		k.set(nil, nil)
		if err := <-done; !errors.Is(err, ErrRevoked) {
			t.Fatalf("Run = %v, want ErrRevoked", err)
		}
		if k.has(dev) {
			t.Fatal("device still connected")
		}
	})
}

func TestRevokedBridgeDisconnectsWhenItsSavedStateCannotBeDeleted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, k := newApplySyncer(t, revokedAdmin)
		dev := newDevice(t)
		s.applyState(bridgeState(t, dev))
		path := filepath.Join(s.cfg.DataDir, cacheFile)
		if err := errors.Join(os.Remove(path), os.MkdirAll(filepath.Join(path, "blocked"), 0o700)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- s.Run(t.Context()) }()
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if k.has(dev) {
			t.Fatal("device still connected")
		}
		select {
		case err := <-done:
			t.Fatalf("Run = %v with the state still saved", err)
		default:
		}
		if err := os.Remove(filepath.Join(path, "blocked")); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrRevoked) {
			t.Fatalf("Run = %v, want ErrRevoked", err)
		}
	})
}

func TestRestartFinishesAnInterruptedRevocationWithoutAdmin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, k := newApplySyncer(t, revokedAdmin)
		dev := newDevice(t)
		s.applyState(bridgeState(t, dev))
		k.set(nil, failRemoval)
		ctx, kill := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		time.Sleep(time.Hour)
		kill()
		if err := <-done; !errors.Is(err, errInjected) || errors.Is(err, ErrRevoked) {
			t.Fatalf("Run = %v, want the failed removal and not ErrRevoked", err)
		}
		if !k.has(dev) {
			t.Fatal("nothing left to finish")
		}

		k.set(nil, nil)
		k.NoHostBridge = true
		if err := RemoveUnsavedPeers(k, s.cfg.DataDir); err != nil {
			t.Fatal(err)
		}
		if k.has(dev) {
			t.Fatal("device still connected after a restart")
		}
		k.NoHostBridge = false
		cfg := s.cfg
		cfg.HTTP = nil
		offline(&cfg)
		runInBubble(t, NewSyncer(cfg))
		time.Sleep(time.Hour)
		synctest.Wait()
		if k.has(dev) {
			t.Fatal("a restart brought the device back")
		}
	})
}

func TestRestartKeepsPeersOfASavedState(t *testing.T) {
	for name, damage := range map[string]bool{"readable": false, "damaged": true} {
		t.Run(name, func(t *testing.T) {
			s, k := newApplySyncer(t, nil)
			dev := newDevice(t)
			s.applyState(bridgeState(t, dev))
			if damage {
				if err := os.WriteFile(filepath.Join(s.cfg.DataDir, cacheFile), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := RemoveUnsavedPeers(k, s.cfg.DataDir); err != nil {
				t.Fatal(err)
			}
			if !k.has(dev) {
				t.Fatal("device disconnected")
			}
		})
	}
}
