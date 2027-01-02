package windows

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/dnsforward"
)

// Backend is the Windows daemon.OS. New fills it with the production parts.
type Backend struct {
	System   System
	NewPlane func(PlaneConfig) (Plane, error)
	Sleep    func(context.Context, time.Duration) error
	Now      func() time.Time
	// After runs f once d has passed.
	After func(d time.Duration, f func())
	// Forward starts the DNS forwarder that Full mode sends every name to.
	Forward func([]netip.AddrPort, *dnsforward.Network) (Forwarder, error)
	Log     *slog.Logger

	held func() // ends the block Hold installed, nil when there is none
}

func (b *Backend) log() *slog.Logger {
	if b.Log != nil {
		return b.Log
	}
	return slog.Default()
}

// Forwarder is a running dnsforward.Server.
type Forwarder interface {
	Addr() netip.AddrPort
	SetNetwork(*dnsforward.Network)
	Done() <-chan struct{}
	Err() error
	Close()
}

// Connect brings a Network up: adapter, data plane, DHCP, routes, DNS and IPv6.
func (b *Backend) Connect(ctx context.Context, spec daemon.Spec) (daemon.Session, error) {
	s := &session{b: b, spec: spec, endpoint: spec.Conn.Endpoint.Addr().Unmap()}
	s.v6.full.Local = spec.LocalIPv6
	if err := s.establish(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
