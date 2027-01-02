package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/syncproto"
)

var errInjected = errors.New("injected")

type faultyKernel struct {
	*Fake
	mu          sync.Mutex
	failCurrent func() error
	failApply   func(Action) error
}

func (k *faultyKernel) set(current func() error, apply func(Action) error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.failCurrent, k.failApply = current, apply
}

func (k *faultyKernel) Current() (Current, error) {
	k.mu.Lock()
	fail := k.failCurrent
	k.mu.Unlock()
	if fail != nil {
		if err := fail(); err != nil {
			return Current{}, err
		}
	}
	return k.Fake.Current()
}

func (k *faultyKernel) Apply(a Action) error {
	k.mu.Lock()
	fail := k.failApply
	k.mu.Unlock()
	if fail != nil {
		if err := fail(a); err != nil {
			return err
		}
	}
	return k.Fake.Apply(a)
}

func (k *faultyKernel) has(key wgtypes.Key) bool {
	c, _ := k.Fake.Current()
	_, ok := c.Peers[key]
	return ok
}

func newApplySyncer(t *testing.T, change func(*SyncConfig)) (*Syncer, *faultyKernel) {
	t.Helper()
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	k := &faultyKernel{Fake: NewFake()}
	cfg := SyncConfig{Kernel: k, Config: Config{PrivateKey: priv, ListenPort: 51820, HostBridge: "br0"}, DataDir: t.TempDir()}
	if change != nil {
		change(&cfg)
	}
	return NewSyncer(cfg), k
}

func newDevice(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func bridgeState(t *testing.T, devices ...wgtypes.Key) []byte {
	t.Helper()
	_, kemPub, err := psk.Generate()
	if err != nil {
		t.Fatal(err)
	}
	peers := []map[string]string{}
	for i, d := range devices {
		ct, _, err := psk.Encapsulate(kemPub, psk.Peers{Device: d})
		if err != nil {
			t.Fatal(err)
		}
		peers = append(peers, map[string]string{"public_key": d.String(), "address": fmt.Sprintf("100.96.0.%d", i+2), "psk": ct})
	}
	b, err := json.Marshal(map[string]any{"subnet": "100.96.0.0/16", "mtu": 1420, "keepalive": 25, "peers": peers})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func runInBubble(t *testing.T, s *Syncer) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	synctest.Wait()
}

func offline(cfg *SyncConfig) {
	cfg.AdminURL = "unreachable:"
	cfg.PollInterval = 24 * time.Hour
}

func TestSyncerRetriesAFailedApplyWithBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, k := newApplySyncer(t, offline)
		runInBubble(t, s)
		kept, revoked := newDevice(t), newDevice(t)
		s.applyState(bridgeState(t, kept, revoked))
		if !k.has(revoked) {
			t.Fatal("device not connected")
		}

		start := time.Now()
		var attempts []time.Duration
		k.set(nil, func(a Action) error {
			if _, ok := a.(RemovePeer); !ok {
				return nil
			}
			attempts = append(attempts, time.Since(start))
			if time.Since(start) < 90*time.Second {
				return errInjected
			}
			return nil
		})
		s.applyState(bridgeState(t, kept))
		time.Sleep(10 * time.Minute)
		synctest.Wait()

		s.mu.Lock()
		defer s.mu.Unlock()
		if k.has(revoked) || !k.has(kept) {
			t.Fatalf("revoked connected %v, kept connected %v", k.has(revoked), k.has(kept))
		}
		var want []time.Duration
		for _, seconds := range []int{0, 1, 3, 7, 15, 31, 61, 91} {
			want = append(want, time.Duration(seconds)*time.Second)
		}
		if attempts = slices.Compact(attempts); !slices.Equal(attempts, want) {
			t.Fatalf("attempts at %v, want %v", attempts, want)
		}
	})
}

func TestSyncerPutsBackRulesAnotherProgramRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, k := newApplySyncer(t, offline)
		runInBubble(t, s)
		s.applyState(bridgeState(t, newDevice(t)))
		if err := k.Fake.Apply(SetBridgeRules{}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(DefaultResolveInterval + time.Second)
		synctest.Wait()
		if c, _ := k.Fake.Current(); c.Rules.Tunnel == nil {
			t.Fatal("the tunnel port is still open")
		}
	})
}

func TestSyncerRetriesTheNewestState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, k := newApplySyncer(t, offline)
		runInBubble(t, s)
		older, newer := newDevice(t), newDevice(t)

		k.set(func() error { return errInjected }, nil)
		s.applyState(bridgeState(t, older))
		time.Sleep(5 * time.Minute)
		s.applyState(bridgeState(t, newer))
		k.set(nil, nil)

		time.Sleep(s.cfg.Retry + time.Millisecond)
		synctest.Wait()
		if k.has(older) || !k.has(newer) {
			t.Fatalf("older connected %v, newer connected %v", k.has(older), k.has(newer))
		}
	})
}

func TestSyncerRetriesSavingTheState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, k := newApplySyncer(t, offline)
		runInBubble(t, s)
		revoked := newDevice(t)
		s.applyState(bridgeState(t, revoked))

		blocker := filepath.Join(s.cfg.DataDir, cacheFile)
		if err := errors.Join(os.Remove(blocker), os.MkdirAll(filepath.Join(blocker, "full"), 0o700)); err != nil {
			t.Fatal(err)
		}
		s.applyState(bridgeState(t))
		if k.has(revoked) {
			t.Fatal("an unsaved state left the revoked device connected")
		}
		if err := os.RemoveAll(blocker); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		d, err := LoadCachedDesired(s.cfg.DataDir)
		if err != nil || len(d.Peers) != 0 {
			t.Fatalf("saved state %+v, %v", d, err)
		}
	})
}

func TestSyncerRetriesSavingPresharedKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kem, kemPub, err := psk.Generate()
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "psks")
		var bridgeKey, dev wgtypes.Key
		s, k := newApplySyncer(t, func(c *SyncConfig) {
			offline(c)
			c.PSKInterval = 24 * time.Hour
			bridgeKey, dev = c.Config.PrivateKey.PublicKey(), newDevice(t)
			if c.PSKs, err = OpenPSKStore(dir, kem, bridgeKey); err != nil {
				t.Fatal(err)
			}
		})
		runInBubble(t, s)
		ct, key, err := psk.Encapsulate(kemPub, psk.Peers{Device: dev, Bridge: bridgeKey})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		state, _ := json.Marshal(map[string]any{"subnet": "100.96.0.0/16", "mtu": 1420, "keepalive": 25,
			"peers": []map[string]string{{"public_key": dev.String(), "address": "100.96.0.2", "psk": ct}}})
		s.applyState(state)
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, err := os.Stat(filepath.Join(dir, pskFile)); err != nil {
			t.Fatalf("keys never saved: %v", err)
		}
		if c, _ := k.Current(); c.Peers[dev].PSK != wgtypes.Key(key) {
			t.Fatal("key not applied")
		}
	})
}

func TestSyncerRemovesRevokedPeersBeforeStepsThatCanFail(t *testing.T) {
	for name, fail := range map[string]func(*faultyKernel){
		"reading other kernel state": func(k *faultyKernel) { k.set(func() error { return errInjected }, nil) },
		"host bridge missing":        func(k *faultyKernel) { k.NoHostBridge = true },
		"any other action": func(k *faultyKernel) {
			k.set(nil, func(a Action) error {
				if _, ok := a.(RemovePeer); ok {
					return nil
				}
				return errInjected
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, k := newApplySyncer(t, nil)
			revoked, added := newDevice(t), newDevice(t)
			s.applyState(bridgeState(t, revoked))
			if !k.has(revoked) {
				t.Fatal("device not connected")
			}
			fail(k)
			s.applyState(bridgeState(t, added))
			if k.has(revoked) {
				t.Fatal("revoked device still connected")
			}
		})
	}
}

func TestSyncerDropsAPollReplyOlderThanAConnection(t *testing.T) {
	revoked, kept := newDevice(t), newDevice(t)
	stale, fresh := bridgeState(t, kept, revoked), bridgeState(t, kept)
	polling, reply, replied := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+syncproto.WSPath, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-polling:
		default:
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		b, _ := syncproto.Frame(syncproto.TypeState, json.RawMessage(fresh))
		if c.Write(r.Context(), websocket.MessageText, b) != nil {
			return
		}
		for {
			if _, _, err := c.Read(r.Context()); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/bridge/state") {
			return
		}
		once.Do(func() { close(polling) })
		<-reply
		_, _ = w.Write(stale)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	s, k := newApplySyncer(t, func(c *SyncConfig) {
		c.AdminURL = srv.URL
		c.PollInterval, c.Retry, c.RetryMax = 5*time.Millisecond, 5*time.Millisecond, 5*time.Millisecond
		c.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			resp, err := http.DefaultTransport.RoundTrip(r)
			if err == nil && r.Method == http.MethodGet {
				resp.Body = &closeNotify{ReadCloser: resp.Body, closed: replied}
			}
			return resp, err
		})}
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	waitUntil(t, func() bool { return k.has(kept) })
	close(reply)
	select {
	case <-replied:
	case <-time.After(5 * time.Second):
		t.Fatal("no poll reply")
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if k.has(revoked) {
		t.Fatal("a late poll reply reconnected the revoked device")
	}
	if d, err := LoadCachedDesired(s.cfg.DataDir); err != nil || len(d.Peers) != 1 {
		t.Fatalf("a late poll reply was saved: %+v, %v", d, err)
	}
}

func TestSyncerAppliesOneStateAtATime(t *testing.T) {
	s, k := newApplySyncer(t, nil)
	for range 20 {
		devices := []wgtypes.Key{newDevice(t), newDevice(t), newDevice(t), newDevice(t)}
		var wg sync.WaitGroup
		for _, d := range devices {
			state := bridgeState(t, d)
			wg.Go(func() { s.applyState(state) })
		}
		wg.Wait()
		saved, err := LoadCachedDesired(s.cfg.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		if cur, _ := k.Current(); len(cur.Peers) != 1 || !k.has(saved.Peers[0].Key) {
			t.Fatalf("the saved state is not the one applied: %d peers", len(cur.Peers))
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type closeNotify struct {
	io.ReadCloser
	once   sync.Once
	closed chan struct{}
}

func (c *closeNotify) Close() error {
	defer c.once.Do(func() { close(c.closed) })
	return c.ReadCloser.Close()
}

func waitUntil(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
	}
}
