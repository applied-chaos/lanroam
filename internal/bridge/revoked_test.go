package bridge_test

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/syncproto"
)

const cacheFile = "desired-state.json"

func answer(status int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// Admin's answers to a credential it does not know, over the WebSocket and when polled.
var (
	revokedSocket = answer(http.StatusUnauthorized, "application/json", `{"code":"unauthorized","message":"invalid or revoked bridge credential"}`+"\n")
	revokedPoll   = answer(http.StatusUnauthorized, "application/json", `{"code":"unauthorized","message":"sign in required"}`+"\n")
)

func adminServer(t *testing.T, socket, poll http.HandlerFunc) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(syncproto.WSPath, socket)
	mux.HandleFunc("/", poll)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func publicKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

// savedStates are desired states with a peer, as each kind of Bridge caches them.
func savedStates(t *testing.T) map[string][]byte {
	t.Helper()
	_, kem, err := psk.Generate()
	if err != nil {
		t.Fatal(err)
	}
	encode := func(v map[string]any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	peer := func(address string) map[string]any {
		key := publicKey(t)
		ct, _, err := psk.Encapsulate(kem, psk.Peers{Device: key})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"public_key": key.String(), "address": address, "psk": ct}
	}
	remote := peer("10.200.0.9")
	remote["kind"], remote["vni"] = "remote_bridge", 1001
	return map[string][]byte{
		"bridge": encode(map[string]any{"subnet": "10.200.0.0/24", "mtu": 1420, "keepalive": 25, "peers": []any{peer("10.200.0.2"), remote}}),
		"remote bridge": encode(map[string]any{"role": "remote_bridge", "subnet": "10.200.0.0/24", "address": "10.200.0.9", "mtu": 1420, "keepalive": 25, "vni": 1001,
			"peers":  []any{},
			"bridge": map[string]string{"public_key": publicKey(t).String(), "endpoint": "203.0.113.1:51820", "kem_public_key": kem}}),
	}
}

func revokedConfig(t *testing.T, k bridge.Kernel, saved []byte, adminURL string) bridge.SyncConfig {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, cacheFile), saved, 0o600); err != nil {
		t.Fatal(err)
	}
	return bridge.SyncConfig{AdminURL: adminURL, Credential: "lrb_secret", DataDir: dir, Kernel: k,
		Config:       bridge.Config{PrivateKey: key, ListenPort: 51820, HostBridge: "br0"},
		Log:          slog.New(slog.DiscardHandler),
		PollInterval: 10 * time.Millisecond, Retry: 10 * time.Millisecond, RetryMax: 10 * time.Millisecond}
}

func connect(t *testing.T, cfg bridge.SyncConfig) {
	t.Helper()
	d, err := bridge.LoadCachedDesired(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if d.Remote != nil {
		if d, _, _, err = bridge.ResolveRemotePSK(cfg.DataDir, cfg.Config.PrivateKey.PublicKey(), d); err != nil {
			t.Fatal(err)
		}
	}
	if d, err = d.ResolveEndpoint(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.Reconcile(cfg.Kernel, cfg.Config, d); err != nil {
		t.Fatal(err)
	}
	if n := peerCount(t, cfg.Kernel); n == 0 {
		t.Fatal("no peers before revocation")
	}
}

func peerCount(t *testing.T, k bridge.Kernel) int {
	t.Helper()
	keys, err := k.Peers()
	if err != nil {
		t.Fatal(err)
	}
	return len(keys)
}

func isSaved(t *testing.T, dir string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(dir, cacheFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func revocationSuite(t *testing.T, k bridge.Kernel) {
	t.Helper()
	down := answer(http.StatusServiceUnavailable, "text/plain", "down")
	for role, saved := range savedStates(t) {
		for via, url := range map[string]string{
			"socket": adminServer(t, revokedSocket, down),
			"poll":   adminServer(t, down, revokedPoll),
		} {
			t.Run(role+" by "+via, func(t *testing.T) {
				cfg := revokedConfig(t, k, saved, url)
				connect(t, cfg)
				if err := bridge.NewSyncer(cfg).Run(t.Context()); !errors.Is(err, bridge.ErrRevoked) {
					t.Fatalf("Run = %v, want ErrRevoked", err)
				}
				if n := peerCount(t, k); n != 0 {
					t.Errorf("%d peers still connected", n)
				}
				if isSaved(t, cfg.DataDir) {
					t.Error("desired state still saved")
				}
			})
		}
	}
}

func TestRevocationFake(t *testing.T) { revocationSuite(t, bridge.NewFake()) }

func TestRevocationFreeBSD(t *testing.T) { revocationSuite(t, newBSDHost(t, "br0").kernel("br0")) }

func TestOtherRefusalsKeepTheBridgeConnected(t *testing.T) {
	// 127.0.0.1 and localhost are different hosts, so Go drops the credential on this redirect.
	dropsCredential := func(final http.HandlerFunc) http.HandlerFunc {
		target := strings.Replace(adminServer(t, final, final), "127.0.0.1", "localhost", 1)
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target+r.URL.Path, http.StatusFound) }
	}
	hangUp := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	saved := savedStates(t)["bridge"]
	for name, h := range map[string]http.HandlerFunc{
		"connection lost":             hangUp,
		"proxy 401 page":              answer(http.StatusUnauthorized, "text/html", "<h1>401 Authorization Required</h1>"),
		"empty 401":                   answer(http.StatusUnauthorized, "", ""),
		"401 with other JSON":         answer(http.StatusUnauthorized, "application/json", `{"error":"unauthorized"}`),
		"401 with another code":       answer(http.StatusUnauthorized, "application/json", `{"code":"login_required","message":"sign in"}`),
		"401 without the credential":  dropsCredential(revokedPoll),
		"proxy 403 page":              answer(http.StatusForbidden, "text/html", "<h1>403 Forbidden</h1>"),
		"403 with the revoked body":   answer(http.StatusForbidden, "application/json", `{"code":"unauthorized","message":"sign in required"}`),
		"proxy 404 page":              answer(http.StatusNotFound, "text/html", "<h1>404 Not Found</h1>"),
		"disabled or suspended":       answer(http.StatusConflict, "application/json", `{"code":"not_ready","message":"disabled"}`),
		"too many connections":        answer(http.StatusTooManyRequests, "application/json", `{"code":"too_many_requests","message":"later"}`),
		"Admin failing":               answer(http.StatusInternalServerError, "application/json", `{"code":"internal","message":"internal error"}`),
		"401 page with a JSON header": answer(http.StatusUnauthorized, "application/json", "<h1>401</h1>"),
	} {
		t.Run(name, func(t *testing.T) {
			sockets, polls := make(chan struct{}, 1000), make(chan struct{}, 1000)
			count := func(c chan struct{}) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					select {
					case c <- struct{}{}:
					default:
					}
					h(w, r)
				}
			}
			k := bridge.NewFake()
			cfg := revokedConfig(t, k, saved, adminServer(t, count(sockets), count(polls)))
			done := make(chan error, 1)
			s := bridge.NewSyncer(cfg)
			go func() { done <- s.Run(t.Context()) }()
			for range 3 {
				for _, c := range []chan struct{}{sockets, polls} {
					select {
					case <-c:
					case err := <-done:
						t.Fatalf("Run stopped: %v", err)
					case <-time.After(5 * time.Second):
						t.Fatal("stopped asking Admin")
					}
				}
			}
			if n := peerCount(t, k); n != 2 {
				t.Errorf("%d peers connected, want 2", n)
			}
			if !isSaved(t, cfg.DataDir) {
				t.Error("desired state deleted")
			}
		})
	}
}
