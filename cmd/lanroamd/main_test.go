package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

func TestNewLoggerWritesJSONAndPopulatesLogRing(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	ring := daemon.NewLogRing(10)
	logger := newLogger(&buf, ring)

	logger.Info("daemon started", "version", "1.0.0")
	logger.Warn("session lost; rebuilding", "network", "Home", "reason", "lease changed")
	logger.Error("up failed", "network", "Home", "err", errors.New("timeout"))

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("json lines = %d, want 3:\n%s", len(lines), buf.String())
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &rec); err != nil {
		t.Fatalf("invalid json %q: %v", lines[2], err)
	}
	if rec["level"] != "ERROR" || rec["msg"] != "up failed" || rec["network"] != "Home" || rec["err"] != "timeout" || rec["time"] == "" {
		t.Fatalf("json record = %+v", rec)
	}

	got := ring.Lines()
	if len(got) != 3 {
		t.Fatalf("ring lines = %d, want 3: %+v", len(got), got)
	}
	if got[0].Level != "info" || got[0].Msg != "daemon started" || got[0].Attrs["version"] != "1.0.0" {
		t.Fatalf("ring[0] = %+v", got[0])
	}
	if got[1].Level != "warn" || got[1].Msg != "session lost; rebuilding" || got[1].Attrs["reason"] != "lease changed" {
		t.Fatalf("ring[1] = %+v", got[1])
	}
	if got[2].Level != "error" || got[2].Msg != "up failed" || got[2].Attrs["err"] != "timeout" {
		t.Fatalf("ring[2] = %+v", got[2])
	}
}
