package main

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/version"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version.String("bridge"))
		return
	}
	if err := run(); err != nil {
		slog.Error("bridge failed", "err", err)
		os.Exit(1)
	}
}

func run() error {
	dataDir := env("LANROAM_DATA_DIR", "/data")
	desiredFile := os.Getenv("LANROAM_DESIRED_STATE_FILE")
	if desiredFile == "" {
		return fmt.Errorf("LANROAM_DESIRED_STATE_FILE is required until Admin sync lands")
	}
	port, err := strconv.Atoi(env("LANROAM_WG_LISTEN_PORT", "51820"))
	if err != nil {
		return fmt.Errorf("LANROAM_WG_LISTEN_PORT: %w", err)
	}
	key, err := bridge.LoadOrCreateKey(dataDir)
	if err != nil {
		return err
	}
	k, err := bridge.NewNetlink()
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	cfg := bridge.Config{PrivateKey: key, ListenPort: port}
	slog.Info("bridge started", "public_key", key.PublicKey().String(), "listen_port", port)

	// ponytail: poll the file; swap for fsnotify or the sync client when it lands
	for {
		if err := reconcileFile(k, cfg, desiredFile); err != nil {
			slog.Error("reconcile failed", "err", err)
		}
		time.Sleep(2 * time.Second)
	}
}

func reconcileFile(k bridge.Kernel, cfg bridge.Config, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	d, err := bridge.ParseDesired(data)
	if err != nil {
		return err
	}
	acts, err := bridge.Reconcile(k, cfg, d)
	if len(acts) > 0 {
		slog.Info("reconciled", "actions", len(acts))
	}
	return err
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
