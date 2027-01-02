package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/endpoint"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/syncproto"
	"github.com/applied-chaos/lanroam/internal/version"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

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

var adminHTTP = &http.Client{Timeout: 15 * time.Second}
