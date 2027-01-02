package e2e

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/vishvananda/netns"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/syncproto"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

const (
	nsRemote, nsRemoteLAN = "lre-remote", "lre-rlan"
	bridgeUnderlay        = "203.0.115.1"
	// bridgeName is the Bridge's dynamic DNS name, known only to the Remote bridge's resolver
	bridgeName = "bridge.e2e.test"
)

// bridgeAdmin is Admin's Bridge-facing sync for one Network with a Bridge and one Remote bridge. Every frame is checked
// against the pinned contract.
type bridgeAdmin struct {
	t                             *testing.T
	checkStatus, checkState       func([]byte) error
	mu                            sync.Mutex
	conns                         map[bridge.Role]chan []byte
	sent                          map[bridge.Role]string
	bridgeKey, bridgeKEM          string
	remoteKey, remoteCT, remoteTo string
	remoteHandshake               time.Time
	remoteLoop                    bool
}

var credentials = map[string]bridge.Role{"lrb_bridge": bridge.RoleBridge, "lrb_remote": bridge.RoleRemoteBridge}

func (a *bridgeAdmin) enrol(w http.ResponseWriter, r *http.Request) {
	var in struct {
		JoinToken string `json:"join_token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	cred, ok := map[string]string{"bridge-token": "lrb_bridge", "remote-token": "lrb_remote"}[in.JoinToken]
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"credential": cred, "network_id": "net_0e2e0e2e", "role": string(credentials[cred])})
}

func (a *bridgeAdmin) ws(w http.ResponseWriter, r *http.Request) {
	who, ok := credentials[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	ctx := r.Context()
	_, b, err := c.Read(ctx)
	var hello syncproto.Hello
	if f, _ := syncproto.Decode(b); err != nil || json.Unmarshal(f.Data, &hello) != nil || hello.ProtocolVersion != syncproto.Version {
		a.t.Errorf("%s hello: %s", who, b)
		return
	}
	out := make(chan []byte, 16)
	a.mu.Lock()
	a.conns[who] = out
	delete(a.sent, who)
	a.pushLocked()
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.conns, who); close(out); a.mu.Unlock() }()
	go func() {
		for b := range out {
			if c.Write(ctx, websocket.MessageText, b) != nil {
				return
			}
		}
	}()
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			return
		}
		f, _ := syncproto.Decode(b)
		if err := a.checkStatus(f.Data); err != nil {
			a.t.Errorf("%s status breaks the contract: %v\n%s", who, err, f.Data)
		}
		var st syncproto.Status
		_ = json.Unmarshal(f.Data, &st)
		a.mu.Lock()
		a.report(who, st)
		a.pushLocked()
		a.mu.Unlock()
	}
}

func (a *bridgeAdmin) report(who bridge.Role, st syncproto.Status) {
	if who == bridge.RoleBridge {
		a.bridgeKey, a.bridgeKEM = st.PublicKey, st.KEMPublicKey
		return
	}
	a.remoteKey, a.remoteLoop = st.PublicKey, st.LoopDetected
	if st.PSKCiphertext != "" {
		a.remoteCT, a.remoteTo = st.PSKCiphertext, st.PSKBridgeKEMPublicKey
	}
	for _, p := range st.Peers {
		if p.PublicKey == a.bridgeKey && p.LastHandshake != nil {
			a.remoteHandshake = *p.LastHandshake
		}
	}
}

// pushLocked sends each connected node its full state; a node not ready yet gets nothing, as Admin answers not_ready.
func (a *bridgeAdmin) pushLocked() {
	states := map[bridge.Role]map[string]any{}
	peers := []map[string]any{}
	if a.remoteCT != "" && a.remoteTo == a.bridgeKEM {
		peers = append(peers, map[string]any{"kind": "remote_bridge", "vni": 11, "public_key": a.remoteKey, "address": "100.96.0.9", "psk": a.remoteCT})
	}
	states[bridge.RoleBridge] = map[string]any{"subnet": "100.96.0.0/16", "mtu": 1420, "keepalive": 25, "peers": peers}
	if a.bridgeKEM != "" {
		states[bridge.RoleRemoteBridge] = map[string]any{"role": bridge.RoleRemoteBridge, "subnet": "100.96.0.0/16", "mtu": 1420, "keepalive": 25, "peers": []any{},
			"address": "100.96.0.9", "vni": 11, "bridge": map[string]string{"public_key": a.bridgeKey, "endpoint": bridgeName + ":51820", "kem_public_key": a.bridgeKEM}}
	}
	for who, out := range a.conns {
		st, ok := states[who]
		if !ok {
			continue
		}
		raw, _ := json.Marshal(st)
		if a.sent[who] == string(raw) {
			continue
		}
		a.sent[who] = string(raw)
		if err := a.checkState(raw); err != nil {
			a.t.Errorf("%s state breaks the contract: %v", who, err)
		}
		b, _ := syncproto.Frame(syncproto.TypeState, json.RawMessage(raw))
		select {
		case out <- b:
		default:
		}
	}
}

func (a *bridgeAdmin) remoteOnline() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.conns[bridge.RoleRemoteBridge] != nil && time.Since(a.remoteHandshake) < syncproto.ConnectedWithin
}

func (a *bridgeAdmin) loopReported() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.remoteLoop
}

func (a *bridgeAdmin) serveIn(ns, addr string) string {
	t := a.t
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := netns.Set(orig); err != nil {
			t.Errorf("leave the namespace: %v", err)
		}
		_ = orig.Close()
	}()
	h, err := netns.GetFromName(ns)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	if err := netns.Set(h); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", addr+":0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /api/v1/bridge/enrol", testadmin.Contract(t)(http.HandlerFunc(a.enrol)))
	mux.HandleFunc("GET /api/v1/bridge/ws", a.ws)
	s := httptest.NewUnstartedServer(mux)
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return s.URL
}

func TestRemoteBridgeJoinsItsLANToTheNetwork(t *testing.T) {
	r := newRig(t)
	for _, ns := range []string{nsRemote, nsRemoteLAN} {
		_, _ = try("ip", "netns", "del", ns)
		sh(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { _, _ = try("ip", "netns", "del", ns) })
		sh(t, "ip", "-n", ns, "link", "set", "lo", "up")
	}
	hosts := filepath.Join("/etc/netns", nsRemote)
	if err := os.MkdirAll(hosts, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(hosts) })
	if err := os.WriteFile(filepath.Join(hosts, "hosts"), []byte(bridgeUnderlay+" "+bridgeName+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, "ip", "link", "add", "ru0", "netns", nsRemote, "type", "veth", "peer", "name", "bu2", "netns", nsBridge)
	sh(t, "ip", "-n", nsBridge, "addr", "add", bridgeUnderlay+"/24", "dev", "bu2")
	sh(t, "ip", "-n", nsRemote, "addr", "add", "203.0.115.2/24", "dev", "ru0")
	sh(t, "ip", "-n", nsBridge, "link", "set", "bu2", "up")
	sh(t, "ip", "-n", nsRemote, "link", "set", "ru0", "up")
	sh(t, "ip", "link", "add", "rlan0", "netns", nsRemoteLAN, "type", "veth", "peer", "name", "r-lan", "netns", nsRemote)
	sh(t, "ip", "-n", nsRemote, "link", "add", "br0", "type", "bridge")
	sh(t, "ip", "-n", nsRemote, "link", "set", "r-lan", "master", "br0")
	sh(t, "ip", "-n", nsRemote, "link", "set", "r-lan", "up")
	sh(t, "ip", "-n", nsRemote, "link", "set", "br0", "up")
	sh(t, "ip", "-n", nsRemoteLAN, "addr", "add", "192.168.160.30/24", "dev", "rlan0")
	sh(t, "ip", "-n", nsRemoteLAN, "link", "set", "rlan0", "up")

	a := &bridgeAdmin{t: t, conns: map[bridge.Role]chan []byte{}, sent: map[bridge.Role]string{},
		checkStatus: testadmin.Schema(t, "BridgeStatus"), checkState: testadmin.Schema(t, "DesiredState")}
	url := a.serveIn(nsBridge, bridgeUnderlay)
	bin := filepath.Join(builtBinDir, "lanroam-bridge")
	node := func(ns, data, token string) {
		start(t, ns, []string{"LANROAM_DATA_DIR=" + filepath.Join(r.dir, data), "LANROAM_HOST_BRIDGE=br0", "LANROAM_ADMIN_URL=" + url,
			"LANROAM_JOIN_TOKEN=" + token, "LANROAM_WG_LISTEN_PORT=51820"}, bin)
	}
	node(nsBridge, "bridge", "bridge-token")
	node(nsRemote, "remote", "remote-token")

	ok := t.Run("the Remote bridge, told its role by its join token and dialling the Bridge by name, goes Online", func(t *testing.T) {
		for end := time.Now().Add(60 * time.Second); !a.remoteOnline(); time.Sleep(time.Second) {
			if time.Now().After(end) {
				t.Fatal("the Remote bridge never went Online")
			}
		}
		if _, err := try("ip", "-n", nsRemote, "link", "show", "vxlan10"); err == nil {
			t.Fatal("the Remote bridge has the Bridge's shared Devices port")
		}
	})
	if !ok {
		t.FailNow()
	}
	t.Run("its LAN shares one segment with the home LAN", func(t *testing.T) {
		eventually(t, "the remote LAN to reach the home LAN host", func() bool {
			_, err := try("ip", "netns", "exec", nsRemoteLAN, "ping", "-c", "2", "-W", "2", "192.168.160.20")
			return err == nil
		})
		if _, err := try("ip", "netns", "exec", nsLAN, "ping", "-c", "2", "-W", "2", "192.168.160.30"); err != nil {
			t.Fatal("the home LAN cannot reach the remote LAN host")
		}
		if _, err := try("ip", "netns", "exec", nsRemoteLAN, "ping", "-c", "2", "-W", "2", "-M", "do", "-s", "1472", "192.168.160.20"); err != nil {
			t.Fatal("a full-size frame does not cross the Remote bridge")
		}
	})
	t.Run("a second link between the LANs is caught in seconds, without a lasting flood, and clears", func(t *testing.T) {
		rx := func() int {
			out, err := try("ip", "netns", "exec", nsRemoteLAN, "cat", "/sys/class/net/rlan0/statistics/rx_packets")
			if err != nil {
				t.Fatal(err)
			}
			n, _ := strconv.Atoi(strings.TrimSpace(out))
			return n
		}
		arp := func() {
			_, _ = try("ip", "netns", "exec", nsLAN, "ping", "-c", "2", "-i", "0.2", "-W", "1", "192.168.160.99")
		}
		sh(t, "ip", "link", "add", "loop-h", "netns", nsBridge, "type", "veth", "peer", "name", "loop-r", "netns", nsRemote)
		sh(t, "ip", "-n", nsBridge, "link", "set", "loop-h", "master", "br0", "up")
		sh(t, "ip", "-n", nsRemote, "link", "set", "loop-r", "master", "br0", "up")
		looped := time.Now()
		arp()
		eventually(t, "Admin to hear Loop detected", a.loopReported)
		t.Logf("Loop detected reached Admin %s after the second link came up", time.Since(looped).Round(100*time.Millisecond))

		before := rx()
		arp()
		time.Sleep(2 * time.Second)
		if n := rx() - before; n > 50 {
			t.Fatalf("the remote LAN host received %d frames in 2s with the loop paused: the flood goes on", n)
		}

		sh(t, "ip", "-n", nsBridge, "link", "del", "loop-h")
		eventually(t, "Admin to hear the loop clear", func() bool { return !a.loopReported() })
		eventually(t, "the sites to reach each other again", func() bool {
			_, err := try("ip", "netns", "exec", nsRemoteLAN, "ping", "-c", "1", "-W", "1", "192.168.160.20")
			return err == nil
		})
	})
}
