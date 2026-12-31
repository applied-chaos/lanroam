//go:build !linux && !darwin && !windows

package main

import (
	"context"
	"errors"
	"net/netip"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
)

// noDataPlane refuses everything until a backend exists for this OS, so no journalled change is silently dropped.
type noDataPlane struct{}

func (noDataPlane) Undo(_ context.Context, op journal.Op) error {
	return errors.New("no data plane backend to undo " + op.Kind)
}

func (noDataPlane) Connect(context.Context, daemon.Spec) (daemon.Session, error) {
	return nil, errors.New("no data plane backend on this OS")
}

func (noDataPlane) Hold(context.Context, daemon.Hold, *journal.Journal) error {
	return errors.New("no data plane backend on this OS")
}

func (noDataPlane) Release(context.Context) error { return nil }

func (noDataPlane) Nameservers(context.Context) []netip.AddrPort { return nil }

var (
	watch    func(context.Context) <-chan daemon.Underlay
	underlay func(context.Context) daemon.Underlay
)

func newOS(string) daemon.OS { return noDataPlane{} }
