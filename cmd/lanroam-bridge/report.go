package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/bridge"
)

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
