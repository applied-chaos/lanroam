//go:build !windows

package main

import (
	"syscall"
	"testing"
	"time"
)

func TestTerminationSignalsStopTheDaemon(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		ctx, stop := untilSignalled(t.Context())
		if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Errorf("%s did not stop the daemon", sig)
		}
		stop()
	}
}
