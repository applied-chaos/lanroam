//go:build !darwin

package main

import (
	"context"
	"errors"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
)

// noDataPlane refuses every undo until a real OS backend exists, so no journalled change is silently dropped.
type noDataPlane struct{}

func (noDataPlane) Undo(_ context.Context, op journal.Op) error {
	return errors.New("no data plane backend to undo " + op.Kind)
}

func (noDataPlane) Connect(context.Context, daemon.Spec) (daemon.Session, error) {
	return nil, errors.New("no data plane backend on this OS")
}

func osBackend() daemon.OS { return noDataPlane{} }
