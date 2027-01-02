package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/endpoint"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/safetext"
	"github.com/applied-chaos/lanroam/internal/syncproto"
	"github.com/applied-chaos/lanroam/internal/version"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const usage = `Usage: lanroam-bridge [command]

With no command, runs the bridge.

Commands:
  status   show the role, whether the kernel matches the desired state, and each peer's last handshake
  health   check that the kernel matches the desired state
  version  show the version
  help     show this text
`

var openWRTInitScript = "/etc/init.d/lanroam"

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(safetext.JSONWriter(os.Stderr), nil)))
	os.Exit(runCommand(os.Args[1:], os.Stdout, os.Stderr))
}

func runCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if err := run(); err != nil {
			slog.Error("bridge failed", "err", err)
			return 1
		}
		return 0
	}
	if len(args) > 1 {
		_, _ = fmt.Fprintf(stderr, "%s takes no arguments\n\n%s", args[0], usage)
		return 2
	}
	switch args[0] {
	case "version":
		_, _ = fmt.Fprintln(stdout, versionLine())
	case "help", "--help", "-h":
		_, _ = fmt.Fprint(stdout, usage)
	case "health":
		if code, ok := viaOpenWRTInit("health", stdout, stderr); ok {
			return code
		}
		var role bridge.Role
		err := withKernel(func(k bridge.Kernel, s settings) (err error) {
			role, err = health(k, s)
			return err
		})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "unhealthy:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, role)
	case "status":
		if code, ok := viaOpenWRTInit("bridge_status", stdout, stderr); ok {
			return code
		}
		if err := withKernel(func(k bridge.Kernel, s settings) error { return status(k, s, stdout) }); err != nil {
			_, _ = fmt.Fprintln(stderr, "unhealthy:", err)
			return 1
		}
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	return 0
}

// viaOpenWRTInit runs the init script's action when the service's settings are not all in the environment, as in a plain
// OpenWRT shell. The script always sets both, so it does not come back here.
func viaOpenWRTInit(action string, stdout, stderr io.Writer) (code int, ok bool) {
	if os.Getenv("LANROAM_HOST_BRIDGE") != "" && os.Getenv("LANROAM_DATA_DIR") != "" {
		return 0, false
	}
	if _, err := os.Stat(openWRTInitScript); err != nil {
		return 0, false
	}
	cmd := exec.Command(openWRTInitScript, action)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		_, _ = fmt.Fprintln(stderr, err)
		return 1, true
	}
	return cmd.ProcessState.ExitCode(), true
}

type settings struct {
	dataDir, hostBridge, desiredFile, adminURL string
	port                                       int
	blockDHCP                                  bool
}

func loadSettings() (settings, error) {
	s := settings{
		dataDir:     env("LANROAM_DATA_DIR", "/data"),
		hostBridge:  os.Getenv("LANROAM_HOST_BRIDGE"),
		desiredFile: os.Getenv("LANROAM_DESIRED_STATE_FILE"),
		adminURL:    os.Getenv("LANROAM_ADMIN_URL"),
	}
	var err error
	if s.port, err = strconv.Atoi(env("LANROAM_WG_LISTEN_PORT", "51820")); err != nil {
		return s, fmt.Errorf("LANROAM_WG_LISTEN_PORT: %w", err)
	}
	if v := os.Getenv("LANROAM_BLOCK_DHCP"); v != "" {
		if s.blockDHCP, err = strconv.ParseBool(v); err != nil {
			return s, fmt.Errorf("LANROAM_BLOCK_DHCP: %w", err)
		}
	}
	return s, nil
}

func (s settings) config(key wgtypes.Key) bridge.Config {
	return bridge.Config{PrivateKey: key, ListenPort: s.port, HostBridge: s.hostBridge, BlockDHCP: s.blockDHCP}
}

func withKernel(f func(bridge.Kernel, settings) error) error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	if s.hostBridge == "" {
		return errNoHostBridge
	}
	k, err := bridge.OpenKernel(s.hostBridge)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return f(k, s)
}

// health compares the kernel with the cached desired state; it never changes anything.
func health(k bridge.Kernel, s settings) (bridge.Role, error) {
	d, err := bridge.LoadCachedDesired(s.dataDir)
	if err != nil {
		return "", err
	}
	return d.Role(), checkHealth(k, s, d)
}

func checkHealth(k bridge.Kernel, s settings, d bridge.Desired) error {
	key, err := bridge.LoadKey(s.dataDir)
	if err != nil {
		return err
	}
	if d.Remote != nil {
		if d, err = bridge.LookupRemotePSK(s.dataDir, d); err != nil {
			return err
		}
	} else {
		kem, err := bridge.LoadKEMKey(s.dataDir)
		if err != nil {
			return err
		}
		pskStore, err := bridge.OpenPSKStore(s.dataDir, kem, key.PublicKey())
		if err != nil {
			return err
		}
		d = pskStore.Peek(d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d, _ = d.ResolveEndpoint(ctx)
	return bridge.Health(k, s.config(key), d)
}

// status writes what health checks and each peer's last handshake, and returns health's error. It changes nothing.
func status(k bridge.Kernel, s settings, w io.Writer) error {
	d, err := bridge.LoadCachedDesired(s.dataDir)
	if err != nil {
		return err
	}
	cur, err := k.Current()
	if err != nil {
		return err
	}
	unhealthy := checkHealth(k, s, d)
	kernel := "matches the desired state"
	if unhealthy != nil {
		kernel = unhealthy.Error()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Role:    %s\nKernel:  %s\n", d.Role(), kernel)
	if len(d.Peers) == 0 {
		b.WriteString("Peers:   none\n")
	} else {
		b.WriteString("Peers:\n")
	}
	for _, p := range d.Peers {
		handshake := "never"
		if at := cur.Peers[p.Key].LastHandshake; !at.IsZero() {
			handshake = max(0, time.Since(at)).Round(time.Second).String() + " ago"
		}
		fmt.Fprintf(&b, "  %s  %-15s  last handshake: %s\n", p.Key, p.Address, handshake)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	return unhealthy
}

var errNoHostBridge = errors.New("LANROAM_HOST_BRIDGE is required: the name of the host bridge containing the LAN NIC")

func run() error {
	s, err := loadSettings()
	if err != nil {
		return err
	}
	if s.hostBridge == "" {
		return errNoHostBridge
	}
	if s.desiredFile == "" && s.adminURL == "" {
		return fmt.Errorf("set LANROAM_ADMIN_URL (enrol with Admin) or LANROAM_DESIRED_STATE_FILE (local file)")
	}
	if s.desiredFile != "" && s.adminURL != "" {
		return fmt.Errorf("set only one of LANROAM_ADMIN_URL and LANROAM_DESIRED_STATE_FILE: two reconcilers would overwrite each other's kernel settings")
	}
	k, err := bridge.OpenKernel(s.hostBridge)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	ctx, stop := untilSignalled(context.Background())
	defer stop()
	return serve(ctx, k, s)
}

// untilSignalled ends at the first SIGINT or SIGTERM; a second one kills the process as usual.
func untilSignalled(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

type dhcpWatcher interface{ Run(context.Context) }

// Variables so that tests need no packet sockets.
var (
	superviseLoopGuard = (*bridge.LoopGuard).Supervise
	newDHCPWatcher     = func(hostBridge string, seen *bridge.DHCPLedger) (dhcpWatcher, error) {
		return bridge.NewDHCPWatcher(hostBridge, seen)
	}
)

// dhcpWatch looks for DHCP servers while this node is a Remote bridge, the only role that reports them.
type dhcpWatch struct {
	ctx        context.Context
	hostBridge string
	seen       *bridge.DHCPLedger
	role       bridge.Role
	stop       context.CancelFunc
}

func newDHCPWatch(ctx context.Context, hostBridge string, seen *bridge.DHCPLedger) *dhcpWatch {
	return &dhcpWatch{ctx: ctx, hostBridge: hostBridge, seen: seen, stop: func() {}}
}

func (w *dhcpWatch) setRole(r bridge.Role) {
	if r == w.role {
		return
	}
	w.role = r
	w.stop()
	if r != bridge.RoleRemoteBridge {
		return
	}
	watcher, err := newDHCPWatcher(w.hostBridge, w.seen)
	if err != nil {
		slog.Warn("not watching for DHCP servers", "err", err)
		return
	}
	ctx, stop := context.WithCancel(w.ctx)
	w.stop = stop
	go watcher.Run(ctx)
}

// runUntilOneStops runs every part until one returns, then stops and waits for the rest.
func runUntilOneStops(ctx context.Context, parts ...func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, len(parts))
	for _, part := range parts {
		go func() { done <- part(ctx) }()
	}
	err := <-done
	cancel()
	for range parts[1:] {
		err = errors.Join(err, <-done)
	}
	return err
}

// serve returns nil once ctx ends.
func serve(ctx context.Context, k bridge.Kernel, s settings) error {
	dataDir, hostBridge, desiredFile, adminURL, port := s.dataDir, s.hostBridge, s.desiredFile, s.adminURL, s.port
	if adminURL != "" {
		// Before reading keys or checking the host bridge: a failure there must not leave a revoked Bridge's peers connected.
		if err := bridge.RemoveUnsavedPeers(k, dataDir); err != nil {
			return err
		}
	}
	key, err := bridge.LoadOrCreateKey(dataDir)
	if err != nil {
		return err
	}
	pskStore, kemPub, err := openPSKs(dataDir, key)
	if err != nil {
		return err
	}
	if cur, err := k.Current(); err != nil {
		return err
	} else if !cur.HostBridge {
		return fmt.Errorf("host bridge %q does not exist: create it and add the LAN NIC before starting the Bridge", hostBridge)
	}
	cfg := s.config(key)
	slog.Info("bridge started", "public_key", key.PublicKey().String(), "listen_port", port)

	guard := bridge.NewLoopGuard(hostBridge, key, slog.Default())
	sync := func(ctx context.Context) error {
		return followFile(ctx, k, cfg, pskStore, guard, dataDir, desiredFile)
	}
	if adminURL != "" {
		cred, err := bridge.EnsureCredential(ctx, adminHTTP, adminURL, dataDir,
			os.Getenv("LANROAM_JOIN_TOKEN"), key.PublicKey(), port)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("enrol: %w", err)
		}
		slog.Info("enrolled with Admin", "admin", adminURL)
		dhcp := &bridge.DHCPLedger{}
		sync = bridge.NewSyncer(bridge.SyncConfig{
			AdminURL: adminURL, Credential: cred, DataDir: dataDir, Version: version.String(), InstallMode: installMode(), HostName: hostName(),
			Kernel: k, Config: cfg, DHCP: dhcp, PSKs: pskStore, KEMPublicKey: kemPub, HTTP: adminHTTP, Pinger: &bridge.ICMPPinger{}, Loop: guard, Log: slog.Default(),
			OnRole: newDHCPWatch(ctx, hostBridge, dhcp).setRole,
		}).Run
	}
	return runUntilOneStops(ctx, sync, func(ctx context.Context) error { return superviseLoopGuard(guard, ctx) })
}

func followFile(ctx context.Context, k bridge.Kernel, cfg bridge.Config, psks *bridge.PSKStore, guard *bridge.LoopGuard, dataDir, path string) error {
	for {
		if err := reconcileFile(k, cfg, psks, guard, dataDir, path); err != nil {
			slog.Error("reconcile failed", "err", err)
		}
		if clock.Sleep(ctx, 2*time.Second) != nil {
			return nil
		}
	}
}

// openPSKs loads the Bridge's ML-KEM key and the saved preshared keys, and returns the public key for Admin.
func openPSKs(dataDir string, key wgtypes.Key) (*bridge.PSKStore, string, error) {
	kem, err := bridge.LoadOrCreateKEMKey(dataDir)
	if err != nil {
		return nil, "", err
	}
	pub, err := psk.PublicKey(kem)
	if err != nil {
		return nil, "", err
	}
	store, err := bridge.OpenPSKStore(dataDir, kem, key.PublicKey())
	return store, pub, err
}

func reconcileFile(k bridge.Kernel, cfg bridge.Config, psks *bridge.PSKStore, guard *bridge.LoopGuard, dataDir, path string) (err error) {
	d, err := bridge.LoadDesired(dataDir, func() ([]byte, error) { return os.ReadFile(path) })
	if errors.Is(err, bridge.ErrNotCached) {
		notCached := err
		defer func() { err = errors.Join(notCached, err) }()
	} else if err != nil {
		return err
	}
	guard.SetRole(d.Role())
	guard.SetPeers(d)
	if _, err := bridge.RemoveStalePeers(k, d); err != nil {
		return err
	}
	if d.Remote == nil {
		if _, err := psks.TickKernel(k); err != nil {
			return err
		}
	}
	if d, err = resolvePSKs(dataDir, cfg.PrivateKey.PublicKey(), psks, d); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if d, err = d.ResolveEndpoint(ctx); err != nil {
		slog.Warn("keeping the last Bridge endpoint", "err", err)
	}
	acts, err := bridge.Reconcile(k, cfg, d)
	if len(acts) > 0 {
		slog.Info("reconciled", "actions", len(acts))
	}
	return err
}

func resolvePSKs(dataDir string, self wgtypes.Key, psks *bridge.PSKStore, d bridge.Desired) (bridge.Desired, error) {
	if d.Remote == nil {
		return psks.Resolve(d)
	}
	d, ct, fresh, err := bridge.ResolveRemotePSK(dataDir, self, d)
	if fresh {
		slog.Info("new preshared key with the Bridge: set this Remote bridge's psk to the ciphertext in the Bridge's desired state",
			"public_key", self.String(), "psk", ct)
	}
	return d, err
}

func installMode() syncproto.InstallMode {
	return syncproto.ParseInstallMode(os.Getenv("LANROAM_INSTALL_MODE"))
}

// validHostName returns the trimmed name, or empty when it isn't a valid DNS name.
func validHostName(h string) string {
	h = strings.TrimSpace(h)
	if !endpoint.ValidDNSName(h) {
		return ""
	}
	return h
}

func hostName() string {
	h, _ := os.Hostname()
	return validHostName(h)
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

var adminHTTP = &http.Client{Timeout: 15 * time.Second}

func versionLine() string { return "lanroam-bridge " + version.String() }
