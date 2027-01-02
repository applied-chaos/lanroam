package windows

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sys "golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dnsforward"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/state"
)

// Live tests change this computer's network and need administrator rights. LANROAM_TAP_INF is the driver's .inf file.
func tapInf(t *testing.T) string {
	t.Helper()
	inf := os.Getenv("LANROAM_TAP_INF")
	if inf == "" {
		t.Skip("set LANROAM_TAP_INF to the tap-windows6 .inf file to test against real adapters (administrator only)")
	}
	return inf
}

// tapAdapters lists the GUIDs of every adapter using the TAP driver, ours or not.
func tapAdapters(t *testing.T) []string {
	t.Helper()
	rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormal)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := range rows {
		if d := rows[i].Description(); len(d) >= 11 && d[:11] == "TAP-Windows" && rows[i].InterfaceAndOperStatusFlags&winipcfg.IAOSFFilterInterface == 0 {
			out = append(out, rows[i].InterfaceGUID.String())
		}
	}
	slices.Sort(out)
	return out
}

// tapDevices lists the TAP devices Plug and Play knows, absent ones too when flags is 0. A removed one stays among the interfaces for a moment longer.
func tapDevices(t *testing.T, flags sys.DIGCF) []string {
	t.Helper()
	set, err := sys.SetupDiGetClassDevsEx(&netClass, "ROOT", 0, flags, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = set.Close() }()
	var out []string
	for i := 0; ; i++ {
		info, err := set.EnumDeviceInfo(i)
		if err != nil {
			return out
		}
		ids, _ := set.DeviceRegistryProperty(info, sys.SPDRP_HARDWAREID)
		if s, ok := ids.([]string); ok && slices.Contains(s, hardwareID) {
			id, _ := set.DeviceInstanceID(info)
			out = append(out, id)
		}
	}
}

func TestInstallAndRemoveAdapterLive(t *testing.T) {
	inf := tapInf(t)
	if err := RemoveAdapter(); err != nil {
		t.Fatal(err)
	}
	within(t, 5*time.Second, "removal of an earlier adapter", func() bool { return len(tapAdapters(t)) == len(tapDevices(t, sys.DIGCF_PRESENT)) })
	others := tapAdapters(t)
	if _, err := (winSystem{}).Adapter(); !errors.Is(err, ErrNoAdapter) {
		t.Fatalf("found an adapter that is not ours: %v", err)
	}
	var first Adapter
	for i := range 2 {
		if reboot, err := InstallAdapter(inf); err != nil || reboot {
			t.Fatalf("reboot %v: %v", reboot, err)
		}
		a, err := (winSystem{}).Adapter()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = a
			if a.Name != adapterName {
				t.Errorf("the adapter is called %q", a.Name)
			}
			t.Logf("installed %+v beside %v", a, others)
		} else if a.GUID != first.GUID {
			t.Errorf("a second install made another adapter: %+v", a)
		}
	}
	if got := tapAdapters(t); len(got) != len(others)+1 {
		t.Errorf("adapters %v, want one more than %v", got, others)
	}
	port, err := openTAP(first.GUID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openTAP(first.GUID); !errors.Is(err, ErrAdapterBusy) {
		t.Errorf("second open: %v, want ErrAdapterBusy", err)
	}
	if err := port.Close(); err != nil {
		t.Error(err)
	}
	for range 2 {
		if err := RemoveAdapter(); err != nil {
			t.Fatal(err)
		}
	}
	within(t, 5*time.Second, "removal", func() bool { return slices.Equal(tapAdapters(t), others) })
	if _, err := InstallAdapter(inf); err != nil {
		t.Fatal(err)
	}
}

func within(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Errorf("no %s within %s", what, limit)
}

// liveBridge describes a throwaway Bridge, read from the file LANROAM_LIVE_BRIDGE names so its keys stay out of the repo.
type liveBridge struct {
	PrivateKey, BridgeKey, PSK string
	Endpoint                   netip.AddrPort
	Device, Bridge             netip.Addr
	// Name resolves only on the Bridge's LAN, by the server LANDNS. A device there answers to LocalName by multicast DNS.
	Name, LANDNS, LocalName string
	// Echo is a TCP echo server on the LAN.
	Echo string
}

func liveSpec(t *testing.T, mode plan.Mode) (daemon.Spec, liveBridge) {
	t.Helper()
	tapInf(t)
	path := os.Getenv("LANROAM_LIVE_BRIDGE")
	if path == "" {
		t.Skip("set LANROAM_LIVE_BRIDGE to a JSON file describing a test Bridge")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var lb liveBridge
	if err := json.Unmarshal(raw, &lb); err != nil {
		t.Fatal(err)
	}
	c := state.Connection{Endpoint: lb.Endpoint, Device: lb.Device, Bridge: lb.Bridge, MTU: 1420, Keepalive: 25}
	for _, k := range []struct {
		to   *state.Key
		text string
	}{{&c.PrivateKey, lb.PrivateKey}, {&c.BridgeKey, lb.BridgeKey}, {&c.PSK, lb.PSK}} {
		if *k.to, err = state.ParseKey(k.text); err != nil {
			t.Fatal(err)
		}
	}
	dir := os.Getenv(killedDir)
	if dir == "" {
		dir = t.TempDir()
	}
	j, err := journal.Open(filepath.Join(dir, "journal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return daemon.Spec{Network: "live", MACSeed: "live-test", Conn: c, Mode: mode, Journal: j, Progress: func(s string) { t.Log(s) }}, lb
}

// table is the routing table and DNS-relevant state to compare around a session, without lifetimes.
func table(t *testing.T) []Route {
	t.Helper()
	rs, err := (winSystem{}).Routes()
	if err != nil {
		t.Fatal(err)
	}
	for i := range rs {
		rs[i].IfaceMetric = 0 // ours differs once the adapter has been set up
	}
	slices.SortFunc(rs, func(a, b Route) int { return compareText(showRoute(a), showRoute(b)) })
	return rs
}

func showRoute(r Route) string { return r.Dest.String() + " " + r.Iface + " " + r.Gateway.String() }

func compareText(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func connectLive(t *testing.T, sp daemon.Spec) daemon.Session {
	t.Helper()
	b := New()
	b.Log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	t.Cleanup(func() {
		for range 2 {
			if err := sp.Journal.Replay(func(op journal.Op) error { return b.Undo(context.Background(), op) }); err != nil {
				t.Error(err)
			}
		}
	})
	start := time.Now()
	s, err := b.Connect(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	t.Logf("connected in %s", time.Since(start).Round(time.Millisecond))
	return s
}

// checkSession is what must hold in both modes.
func checkSession(t *testing.T, s daemon.Session, lb liveBridge) {
	t.Helper()
	h := s.Health(context.Background())
	t.Logf("health %+v", h)
	if h.State != daemon.SessionConnected {
		t.Fatalf("state %s: %s", h.State, h.Reason)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := (&net.Resolver{}).LookupHost(ctx, lb.Name)
	if err != nil {
		t.Errorf("the LAN's own name does not resolve: %v", err)
	}
	t.Logf("%s is %v", lb.Name, addrs)
	if _, err := (&net.Resolver{}).LookupHost(ctx, "github.com"); err != nil {
		t.Errorf("a public name does not resolve: %v", err)
	}
}

func sourceTo(t *testing.T, to string) string {
	t.Helper()
	c, err := net.Dial("udp4", to)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	host, _, _ := net.SplitHostPort(c.LocalAddr().String())
	return host
}

// TestBulkTransferLive sends enough at once to keep queues full, which light traffic never does.
func TestBulkTransferLive(t *testing.T) {
	sp, lb := liveSpec(t, plan.Subnet)
	if lb.Echo == "" {
		t.Skip("the test Bridge names no echo server")
	}
	connectLive(t, sp)
	c, err := net.DialTimeout("tcp4", lb.Echo, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	sent := make([]byte, 32<<20)
	rng := rand.NewChaCha8([32]byte{1})
	_, _ = rng.Read(sent)
	start := time.Now()
	werr := make(chan error, 1)
	go func() { _, err := c.Write(sent); werr <- err }()
	got := make([]byte, len(sent))
	n, err := io.ReadFull(c, got)
	took := time.Since(start)
	t.Logf("%d MB each way at once in %s, %.0f Mbit/s", n>>20, took.Round(time.Millisecond), float64(n)*8/took.Seconds()/1e6)
	if werr := <-werr; err != nil || werr != nil {
		t.Fatalf("echo: %v, %v", err, werr)
	}
	if !bytes.Equal(got, sent) {
		t.Error("the data came back changed")
	}
	// Damaged frames are dropped and sent again, so they show as a crawl.
	if took > 15*time.Second {
		t.Errorf("took %s", took)
	}
}

func TestSubnetModeLive(t *testing.T) {
	sp, lb := liveSpec(t, plan.Subnet)
	before := table(t)
	physical := sourceTo(t, "192.0.2.1:9")
	t.Run("connected", func(t *testing.T) {
		s := connectLive(t, sp)
		checkSession(t, s, lb)
		if got := sourceTo(t, "192.0.2.1:9"); got != physical {
			t.Errorf("internet traffic leaves from %s, want %s", got, physical)
		}
	})
	if after := table(t); !slices.Equal(after, before) {
		t.Errorf("routes after %v\nbefore %v", after, before)
	}
}

// TestFullModeLive moves this computer's default route for a few seconds. Arrange a rollback that does not depend on it.
func TestFullModeLive(t *testing.T) {
	sp, lb := liveSpec(t, plan.Full)
	before := table(t)
	physical := sourceTo(t, sp.Conn.Endpoint.String())
	var router string
	for _, r := range before {
		if r.Dest == netip.MustParsePrefix("0.0.0.0/0") {
			router = r.Gateway.String()
		}
	}
	t.Run("connected", func(t *testing.T) {
		s := connectLive(t, sp)
		checkSession(t, s, lb)
		if got, want := sourceTo(t, "192.0.2.1:9"), s.Health(context.Background()).Lease; got != want {
			t.Errorf("internet traffic leaves from %s, want %s", got, want)
		}
		if got := sourceTo(t, sp.Conn.Endpoint.String()); got != physical {
			t.Errorf("traffic to the Bridge leaves from %s, want %s", got, physical)
		}
		for _, to := range []string{"github.com:443", lb.LANDNS + ":53"} {
			c, err := net.DialTimeout("tcp4", to, 5*time.Second)
			if err != nil {
				t.Errorf("no TCP through the LAN: %v", err)
				continue
			}
			t.Logf("TCP %s to %s", c.LocalAddr(), to)
			_ = c.Close()
		}
		start := time.Now()
		if _, err := net.LookupHost(fmt.Sprintf("missing-%d.example.com", start.UnixNano())); err == nil || time.Since(start) > 3*time.Second {
			t.Errorf("a name that does not exist took %s: %v", time.Since(start), err)
		}
		if err := askDNS(router + ":53"); err == nil {
			t.Error("DNS to the physical network's router was not blocked")
		}
		if err := askDNS(lb.LANDNS + ":53"); err != nil {
			t.Errorf("DNS through the LAN: %v", err)
		}
	})
	if after := table(t); !slices.Equal(after, before) {
		t.Errorf("routes after %v\nbefore %v", after, before)
	}
	if err := askDNS(router + ":53"); err != nil {
		t.Errorf("DNS stayed blocked after the session: %v", err)
	}
}

// askDNS sends server a query for github.com and waits for any answer.
func askDNS(server string) error {
	c, err := net.Dial("udp4", server)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if _, err := c.Write([]byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06github\x03com\x00\x00\x01\x00\x01")); err != nil {
		return err
	}
	_, err = c.Read(make([]byte, 512))
	return err
}

// killedDir holds the journal of a session that TestKilledSessionLive kills.
const killedDir = "LANROAM_LIVE_KILLED_DIR"

func TestKilledSessionLive(t *testing.T) {
	if os.Getenv(killedDir) != "" {
		sp, _ := liveSpec(t, plan.Subnet)
		sp.Routes = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
		b := New()
		if _, err := b.Connect(context.Background(), sp); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(os.Getenv(killedDir), "up"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		return
	}
	liveSpec(t, plan.Subnet)
	before, dir := table(t), t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestKilledSessionLive$")
	cmd.Env = append(os.Environ(), killedDir+"="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	within(t, 30*time.Second, "connection", func() bool { _, err := os.Stat(filepath.Join(dir, "up")); return err == nil })
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if slices.Equal(table(t), before) {
		t.Error("a killed session left no routes, so this proves nothing about undoing them")
	}
	j, err := journal.Open(filepath.Join(dir, "journal"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	b := New()
	for _, op := range j.Pending() {
		t.Logf("left behind: %+v", op)
	}
	if err := j.Replay(func(op journal.Op) error { return b.Undo(context.Background(), op) }); err != nil {
		t.Fatal(err)
	}
	if after := table(t); !slices.Equal(after, before) {
		t.Errorf("routes after %v\nbefore %v", after, before)
	}
	checkNoDNSRule(t)
}

func TestLostAdapterLive(t *testing.T) {
	inf := tapInf(t)
	sp, _ := liveSpec(t, plan.Subnet)
	before := table(t)
	t.Run("connected", func(t *testing.T) {
		s := connectLive(t, sp)
		if err := RemoveAdapter(); err != nil {
			t.Fatal(err)
		}
		h := s.Health(context.Background())
		t.Logf("health %+v", h)
		if h.State != daemon.SessionLost {
			t.Errorf("state %s", h.State)
		}
	})
	if _, err := InstallAdapter(inf); err != nil {
		t.Fatal(err)
	}
	ours := func(r Route) bool { return r.Dest == netip.MustParsePrefix("fe80::/64") } // the new adapter's GUID differs
	if a, b := slices.DeleteFunc(table(t), ours), slices.DeleteFunc(before, ours); !slices.Equal(a, b) {
		t.Errorf("routes after %v\nbefore %v", a, b)
	}
}

func TestWatchReportsRouteChangesLive(t *testing.T) {
	tapInf(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := Watch(ctx)
	first := <-ch
	t.Logf("on %+v", first)
	if first.Interface == "" || !first.Source.IsValid() {
		t.Fatalf("underlay %+v", first)
	}
	r := Route{Dest: netip.MustParsePrefix("198.51.100.7/32"), Iface: first.Interface, Gateway: first.Gateway}
	if err := (winSystem{}).AddRoute(r); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := (winSystem{}).DeleteRoute(r); err != nil {
			t.Error(err)
		}
	}()
	select {
	case u := <-ch:
		if u != first {
			t.Errorf("an unrelated route moved us to %+v", u)
		}
	case <-time.After(5 * time.Second):
		t.Error("no signal after a route change")
	}
}

// TestKilledFullModeLive measures how long a crash leaves the computer without DNS once the daemon is back.
func TestKilledFullModeLive(t *testing.T) {
	dir := os.Getenv(killedDir)
	if dir != "" {
		sp, _ := liveSpec(t, plan.Full)
		if _, err := New().Connect(context.Background(), sp); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "up"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		return
	}
	liveSpec(t, plan.Full)
	before := table(t)
	dir = t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestKilledFullModeLive$")
	cmd.Env = append(os.Environ(), killedDir+"="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	within(t, 30*time.Second, "connection", func() bool { _, err := os.Stat(filepath.Join(dir, "up")); return err == nil })
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	lookup := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := net.DefaultResolver.LookupHost(ctx, "github.com")
		return err
	}
	t.Logf("DNS before the daemon is back: %v", lookup())
	start := time.Now()
	j, err := journal.Open(filepath.Join(dir, "journal"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	b := New()
	if err := j.Replay(func(op journal.Op) error { return b.Undo(context.Background(), op) }); err != nil {
		t.Fatal(err)
	}
	undone := time.Since(start)
	within(t, 10*time.Second, "DNS after the undo", func() bool { return lookup() == nil })
	checkNoDNSRule(t)
	t.Logf("undone in %s, DNS back after %s", undone.Round(time.Millisecond), time.Since(start).Round(time.Millisecond))
	if after := table(t); !slices.Equal(after, before) {
		t.Errorf("routes after %v\nbefore %v", after, before)
	}
}

func lookup(t *testing.T, name string) (took time.Duration, addrs []string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := time.Now()
	addrs, err = net.DefaultResolver.LookupHost(ctx, name)
	took = time.Since(start)
	t.Logf("%s: %v %v in %s", name, addrs, err, took.Round(time.Millisecond))
	return took, addrs, err
}

func unknown(tld string) string { return fmt.Sprintf("missing-%d.%s", time.Now().UnixNano(), tld) }

// takeDNSPorts plays another program on every address the forwarder would use.
func takeDNSPorts(t *testing.T) (release func()) {
	t.Helper()
	var held []io.Closer
	for _, a := range dnsforward.DefaultAddrs {
		c, err := net.ListenPacket("udp4", a.String())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	return func() {
		for _, c := range held {
			_ = c.Close()
		}
	}
}

func TestForwarderLive(t *testing.T) {
	sp, lb := liveSpec(t, plan.Full)
	if lb.LocalName == "" {
		t.Skip("the test Bridge names no multicast DNS device")
	}
	works := func(t *testing.T) {
		t.Helper()
		for _, name := range []string{"github.com", lb.Name} {
			if took, _, err := lookup(t, name); err != nil || took > 2*time.Second {
				t.Errorf("%s: %v after %s", name, err, took)
			}
		}
		if took, _, err := lookup(t, unknown("example.com")); err == nil || took > 2*time.Second {
			t.Errorf("an unknown name took %s: %v", took, err)
		}
	}
	t.Run("connected", func(t *testing.T) {
		s := connectLive(t, sp)
		works(t)
		if took, addrs, err := lookup(t, lb.LocalName); err != nil || len(addrs) == 0 || took > 2*time.Second {
			t.Errorf("%s: %v after %s", lb.LocalName, err, took)
		}
		if took, _, err := lookup(t, unknown("local")); err == nil || took > 3*time.Second {
			t.Errorf("a .local name nobody has took %s: %v", took, err)
		}
		current := func() Forwarder {
			d := &s.(*session).dns
			d.mu.Lock()
			defer d.mu.Unlock()
			return d.forwarder
		}
		for range maxRestarts {
			old := current()
			old.Close()
			within(t, 5*time.Second, "restart", func() bool { return current() != old && current() != nil })
			works(t)
		}
		current().Close()
		start := time.Now()
		within(t, 5*time.Second, "names without the forwarder", func() bool { _, err := net.LookupHost("github.com"); return err == nil })
		t.Logf("names back %s after the forwarder stopped", time.Since(start).Round(time.Millisecond))
		works(t)
	})
	checkNoDNSRule(t)
	t.Run("ports taken", func(t *testing.T) {
		release := takeDNSPorts(t)
		defer release()
		sp, _ := liveSpec(t, plan.Full)
		s := connectLive(t, sp)
		if s.(*session).dns.forwarder != nil {
			t.Error("the forwarder started on a taken port")
		}
		works(t)
	})
	checkNoDNSRule(t)
}

func TestDNSRuleIsVolatileLive(t *testing.T) {
	tapInf(t)
	w := winSystem{}
	if err := w.RouteDNS([]string{"lanroam-volatile.example"}, []netip.Addr{netip.MustParseAddr("192.0.2.1")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for range 2 {
			if err := w.UnrouteDNS(); err != nil {
				t.Error(err)
			}
		}
	})
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, dnsRule, registry.CREATE_SUB_KEY)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = k.Close() }()
	// Windows refuses a lasting key inside a volatile one.
	if sub, _, err := registry.CreateKey(k, "lasting", registry.SET_VALUE); !errors.Is(err, sys.ERROR_CHILD_MUST_BE_VOLATILE) {
		if err == nil {
			_ = sub.Close()
			_ = registry.DeleteKey(k, "lasting")
		}
		t.Errorf("the rule would survive a reboot: %v", err)
	}
}

func checkNoDNSRule(t *testing.T) {
	t.Helper()
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, dnsRule, registry.QUERY_VALUE); err == nil {
		_ = k.Close()
		t.Error("the DNS rule is still there")
	}
}

func TestShadowedRouteLive(t *testing.T) {
	sp, _ := liveSpec(t, plan.Subnet)
	u := CurrentUnderlay(winSystem{})
	inside := Route{Dest: netip.MustParsePrefix("10.77.77.64/26"), Iface: u.Interface, Gateway: u.Gateway, Metric: 7}
	if err := (winSystem{}).AddRoute(inside); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := (winSystem{}).DeleteRoute(inside); err != nil {
			t.Error(err)
		}
	})
	before := table(t)
	t.Run("connected", func(t *testing.T) {
		connectLive(t, sp)
		if slices.ContainsFunc(table(t), inside.same) {
			t.Error("a route inside the home LAN still leads to the physical network")
		}
	})
	if after := table(t); !slices.Equal(after, before) {
		t.Errorf("routes after %v\nbefore %v", after, before)
	}
}

func TestBlockIPv6Live(t *testing.T) {
	tapInf(t)
	a, err := (winSystem{}).Adapter()
	if err != nil {
		t.Fatal(err)
	}
	u := CurrentUnderlay(winSystem{})
	l, err := luidOf(u.Interface)
	if err != nil {
		t.Fatal(err)
	}
	mine := netip.MustParsePrefix("2001:db8:77::5/64")
	if err := l.AddIPAddress(mine); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := l.DeleteIPAddress(mine); err != nil {
			t.Error(err)
		}
	})
	within(t, 5*time.Second, "test address", func() bool {
		as, _ := (winSystem{}).Addresses(u.Interface)
		return slices.ContainsFunc(as, func(a Address) bool { return a.Prefix.Addr() == mine.Addr() && a.Preferred })
	})
	dial := func(to string) error {
		c, err := net.DialTimeout("tcp6", to, time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	const other, endpoint = "[2001:db8:77::1]:443", "[2001:db8:77::2]:443"
	if err := dial(other); errors.Is(err, sys.WSAEACCES) {
		t.Fatalf("blocked before the filter: %v", err)
	}
	release, err := (winSystem{}).BlockIPv6(a.GUID, netip.MustParseAddr("2001:db8:77::2"))
	if err != nil {
		t.Fatal(err)
	}
	if err := dial(other); !errors.Is(err, sys.WSAEACCES) {
		t.Errorf("public IPv6 was not blocked: %v", err)
	}
	if err := dial(endpoint); errors.Is(err, sys.WSAEACCES) {
		t.Errorf("the Bridge was blocked: %v", err)
	}
	release()
	if err := dial(other); errors.Is(err, sys.WSAEACCES) {
		t.Errorf("still blocked after release: %v", err)
	}
}

func TestOnlyDNSLive(t *testing.T) {
	tapInf(t)
	a, err := (winSystem{}).Adapter()
	if err != nil {
		t.Fatal(err)
	}
	blocked := func(to string) bool {
		c, err := net.DialTimeout("tcp", to, time.Second)
		if err == nil {
			_ = c.Close()
		}
		return errors.Is(err, sys.WSAEACCES)
	}
	const server, other, web = "192.0.2.53:53", "192.0.2.54:53", "192.0.2.54:443"
	s := &session{b: &Backend{System: winSystem{}}, adapter: a}
	defer s.releaseDNS()
	for _, tc := range []struct {
		servers []netip.AddrPort
		server  bool // blocked
	}{
		{nil, true},
		{[]netip.AddrPort{netip.MustParseAddrPort(server), netip.MustParseAddrPort("[2001:db8:77::53]:53")}, false},
		{nil, true},
	} {
		if err := s.holdNames(tc.servers); err != nil {
			t.Fatal(err)
		}
		if got := blocked(server); got != tc.server {
			t.Errorf("open to %v: the server is blocked %v, want %v", tc.servers, got, tc.server)
		}
		if !blocked(other) || blocked(web) {
			t.Errorf("open to %v: another server must be blocked, and only for lookups", tc.servers)
		}
	}
	s.releaseDNS()
	if blocked(other) {
		t.Error("still blocked after release")
	}
}

func TestBlockLocalLANLive(t *testing.T) {
	tapInf(t)
	a, err := (winSystem{}).Adapter()
	if err != nil {
		t.Fatal(err)
	}
	u := CurrentUnderlay(winSystem{})
	if !u.Gateway.Is4() {
		t.Skip("needs a physical network with an IPv4 router")
	}
	dial := func() error {
		c, err := net.DialTimeout("tcp4", netip.AddrPortFrom(u.Gateway, 443).String(), time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	if err := dial(); errors.Is(err, sys.WSAEACCES) {
		t.Fatalf("blocked before the filter: %v", err)
	}
	s := &session{b: &Backend{System: winSystem{}}, adapter: a, path: Route{Iface: u.Interface}, spec: daemon.Spec{Mode: plan.Full, BlockLocalLAN: true}}
	if err := s.keepLocalLANBlocked(); err != nil {
		t.Fatal(err)
	}
	defer s.releaseLocalLAN()
	if err := dial(); !errors.Is(err, sys.WSAEACCES) {
		t.Errorf("the local router was not blocked: %v", err)
	}
	s.releaseLocalLAN()
	if err := dial(); errors.Is(err, sys.WSAEACCES) {
		t.Errorf("still blocked after release: %v", err)
	}
}

// leftovers counts what an adapter can leave behind: devices, absent ones included, and connections.
func leftovers(t *testing.T) (devices, connections []string) {
	t.Helper()
	keys := func(path string) []string {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = k.Close() }()
		names, err := k.ReadSubKeyNames(-1)
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(names)
		return names
	}
	return tapDevices(t, 0), keys(`SYSTEM\CurrentControlSet\Control\Network\` + netClass.String())
}

func TestReinstallingLeavesNothingBehindLive(t *testing.T) {
	inf := tapInf(t)
	if err := RemoveAdapter(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := InstallAdapter(inf); err != nil {
			t.Error(err)
		}
	})
	// Windows drops a removed adapter's connection a moment later.
	within(t, 5*time.Second, "settling", func() bool {
		_, a := leftovers(t)
		time.Sleep(time.Second)
		_, b := leftovers(t)
		return slices.Equal(a, b)
	})
	devices, connections := leftovers(t)
	clean := func() bool {
		d, c := leftovers(t)
		return slices.Equal(d, devices) && slices.Equal(c, connections)
	}
	for range 5 {
		if _, err := InstallAdapter(inf); err != nil {
			t.Fatal(err)
		}
		if got, _ := leftovers(t); len(got) != len(devices)+1 {
			t.Errorf("devices with ours installed: %v", got)
		}
		if err := RemoveAdapter(); err != nil {
			t.Fatal(err)
		}
		within(t, 5*time.Second, "clean removal", clean)
	}
	for range 2 { // two interrupted installs
		d, err := registerDevice()
		if err != nil {
			t.Fatal(err)
		}
		d.close()
	}
	if got, _ := leftovers(t); len(got) != len(devices)+2 {
		t.Fatalf("the interrupted installs left %v, so this proves nothing", got)
	}
	if _, err := InstallAdapter(inf); err != nil {
		t.Fatal(err)
	}
	if got, _ := leftovers(t); len(got) != len(devices)+1 {
		t.Errorf("devices after repairing: %v", got)
	}
	if _, err := InstallAdapter(filepath.Join(t.TempDir(), "missing.inf")); err == nil {
		t.Error("a missing driver file was accepted")
	}
	if err := RemoveAdapter(); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallAdapter(filepath.Join(t.TempDir(), "missing.inf")); err == nil {
		t.Log("the driver was already in the store, so a missing file does not matter")
		if err := RemoveAdapter(); err != nil {
			t.Fatal(err)
		}
	}
	within(t, 5*time.Second, "clean failure", clean)
}

// tapPackages lists the TAP driver packages in the driver store.
func tapPackages(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(os.Getenv("SystemRoot"), "INF", "oem*.inf"))
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(files, func(f string) bool {
		b, err := os.ReadFile(f)
		return err != nil || !strings.Contains(string(b), hardwareID)
	})
}

// TestDriverUpdateLive checks which driver our adapter gets. What it expects depends on whether another adapter uses the driver.
func TestDriverUpdateLive(t *testing.T) {
	newer, older := tapInf(t), os.Getenv("LANROAM_TAP_INF_OLD")
	if older == "" {
		t.Skip("set LANROAM_TAP_INF_OLD to the .inf file of an older signed tap-windows6")
	}
	if err := RemoveAdapter(); err != nil {
		t.Fatal(err)
	}
	version := func(inf string) string {
		b, err := os.ReadFile(inf)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := infVersion(b)
		if !ok {
			t.Fatalf("no version in %s", inf)
		}
		return fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])
	}
	install := func(inf, want string) {
		t.Helper()
		reboot, err := InstallAdapter(inf)
		if err != nil {
			t.Fatal(err)
		}
		a, err := (winSystem{}).Adapter()
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("given %s: adapter has %s, restart needed %v, packages %d", version(inf), a.Driver, reboot, len(tapPackages(t)))
		if a.Driver != want {
			t.Errorf("driver %s, want %s", a.Driver, want)
		}
	}
	connect := func(t *testing.T) {
		sp, lb := liveSpec(t, plan.Subnet)
		checkSession(t, connectLive(t, sp), lb)
	}
	shared, err := driverIsShared()
	if err != nil {
		t.Fatal(err)
	}
	before := tapPackages(t)
	if shared {
		theirs := os.Getenv("LANROAM_TAP_SHARED_VERSION")
		if theirs == "" {
			t.Skip("another adapter uses the driver: set LANROAM_TAP_SHARED_VERSION to its version")
		}
		install(newer, theirs)
		install(newer, theirs)
		t.Run("connects", connect)
	} else {
		install(older, version(older))
		t.Run("connects on the older driver", connect)
		install(newer, version(newer))
		t.Run("connects after the update", connect)
		install(older, version(newer))
		if got := tapPackages(t); len(got) != len(before)+1 {
			t.Errorf("driver packages %v, want one more than %v", got, before)
		}
	}
	if err := RemoveAdapter(); err != nil {
		t.Fatal(err)
	}
	if got := tapPackages(t); !slices.Equal(got, before) {
		t.Errorf("driver packages %v, want %v", got, before)
	}
}
