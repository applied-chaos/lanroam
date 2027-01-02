package macos

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/daemon"
)

const (
	hostIface = "feth100"
	peerIface = "feth101"
	dnsKey    = "State:/Network/Service/lanroam/DNS"
	ipv4Key   = "State:/Network/Service/lanroam/IPv4"
	ipv6Key   = "State:/Network/Service/lanroam/IPv6"
)

// Backend is the macOS daemon.OS. Zero fields get production defaults from New.
type Backend struct {
	Runner   Runner
	NewPlane func(PlaneConfig) (Plane, error)
	Sleep    func(context.Context, time.Duration) error
	Log      *slog.Logger

	pf pfRef // the hold's
	// filtering: a session's rules are in force, so Release must leave them.
	filtering atomic.Bool
}

// New returns the production backend.
func New() *Backend {
	return &Backend{
		Runner:   execRunner{},
		NewPlane: NewPlane,
		Sleep:    clock.Sleep,
	}
}

func (b *Backend) log() *slog.Logger {
	if b.Log != nil {
		return b.Log
	}
	return slog.Default()
}

// Connect brings a Network up: feth pair, data plane, DHCP, routes, DNS and IPv6.
func (b *Backend) Connect(ctx context.Context, spec daemon.Spec) (daemon.Session, error) {
	s := newSession(b, spec)
	if err := s.establish(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
