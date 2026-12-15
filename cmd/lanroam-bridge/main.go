package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/version"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(versionLine())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "health" {
		if err := health(); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		slog.Error("bridge failed", "err", err)
		os.Exit(1)
	}
}

// health compares the kernel with the cached desired state; it never changes anything.
func health() error {
	dataDir := env("LANROAM_DATA_DIR", "/data")
	hostBridge := os.Getenv("LANROAM_HOST_BRIDGE")
	d, err := bridge.LoadCachedDesired(dataDir)
	if err != nil {
		return err
	}
	key, err := bridge.LoadOrCreateKey(dataDir)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(env("LANROAM_WG_LISTEN_PORT", "51820"))
	if err != nil {
		return fmt.Errorf("LANROAM_WG_LISTEN_PORT: %w", err)
	}
	k, err := bridge.NewNetlink(hostBridge)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return bridge.Health(k, bridge.Config{PrivateKey: key, ListenPort: port, HostBridge: hostBridge}, d)
}

func run() error {
	dataDir := env("LANROAM_DATA_DIR", "/data")
	hostBridge := os.Getenv("LANROAM_HOST_BRIDGE")
	if hostBridge == "" {
		return fmt.Errorf("LANROAM_HOST_BRIDGE is required: the name of the host bridge containing the LAN NIC")
	}
	desiredFile := os.Getenv("LANROAM_DESIRED_STATE_FILE")
	adminURL := os.Getenv("LANROAM_ADMIN_URL")
	if desiredFile == "" && adminURL == "" {
		return fmt.Errorf("set LANROAM_ADMIN_URL (enrol with Admin) or LANROAM_DESIRED_STATE_FILE (local file)")
	}
	port, err := strconv.Atoi(env("LANROAM_WG_LISTEN_PORT", "51820"))
	if err != nil {
		return fmt.Errorf("LANROAM_WG_LISTEN_PORT: %w", err)
	}
	key, err := bridge.LoadOrCreateKey(dataDir)
	if err != nil {
		return err
	}
	k, err := bridge.NewNetlink(hostBridge)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	if cur, err := k.Current(); err != nil {
		return err
	} else if !cur.HostBridge {
		return fmt.Errorf("host bridge %q does not exist: create it and add the LAN NIC before starting the Bridge", hostBridge)
	}
	cfg := bridge.Config{PrivateKey: key, ListenPort: port, HostBridge: hostBridge}
	slog.Info("bridge started", "public_key", key.PublicKey().String(), "listen_port", port)

	done := make(chan error, 1)
	if adminURL != "" {
		cred, err := bridge.EnsureCredential(context.Background(), adminHTTP, adminURL, dataDir,
			os.Getenv("LANROAM_JOIN_TOKEN"), key.PublicKey(), port)
		if err != nil {
			return fmt.Errorf("enrol: %w", err)
		}
		slog.Info("enrolled with Admin", "admin", adminURL)
		sc := bridge.NewSyncer(bridge.SyncConfig{
			AdminURL: adminURL, Credential: cred, DataDir: dataDir, Version: version.String(), InstallMode: installMode(),
			Kernel: k, Config: cfg, HTTP: adminHTTP, Pinger: &bridge.ICMPPinger{}, Log: slog.Default(),
		})
		go func() { done <- sc.Run(context.Background()) }()
	}
	if desiredFile != "" {
		// ponytail: poll the file; swap for fsnotify or the sync client when it lands
		go func() {
			for {
				if err := reconcileFile(k, cfg, dataDir, desiredFile); err != nil {
					slog.Error("reconcile failed", "err", err)
				}
				time.Sleep(2 * time.Second)
			}
		}()
	}
	return <-done
}

func reconcileFile(k bridge.Kernel, cfg bridge.Config, dataDir, path string) error {
	d, err := bridge.LoadDesired(dataDir, func() ([]byte, error) { return os.ReadFile(path) })
	if err != nil {
		return err
	}
	acts, err := bridge.Reconcile(k, cfg, d)
	if len(acts) > 0 {
		slog.Info("reconciled", "actions", len(acts))
	}
	return err
}

// installMode is set by the installer or image; anything else is reported as unknown.
func installMode() string {
	switch m := os.Getenv("LANROAM_INSTALL_MODE"); m {
	case "native", "docker":
		return m
	}
	return ""
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

var adminHTTP = &http.Client{Timeout: 15 * time.Second}

func versionLine() string { return "lanroam-bridge " + version.String() }
