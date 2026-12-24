package daemon_test

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
)

type dynamicValuer struct{ val string }

func (d dynamicValuer) LogValue() slog.Value { return slog.StringValue(d.val) }

func TestLogRingRecordsStructuredLevelsAndEvictsOldest(t *testing.T) {
	t.Parallel()
	r := daemon.NewLogRing(3)
	l := slog.New(r)
	l.Debug("connecting")
	// An info message containing "failed" and "error" must stay info: no string scraping.
	l.Info("previous error cleared; reconnect failed count reset", "network", "Home")
	l.Warn("handshake slow", "age", 2*time.Minute)
	l.Error("tunnel dropped", "err", errors.New("timeout"))

	got := r.Lines()
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3: %+v", len(got), got)
	}
	if got[0].Level != "info" || got[0].Msg != "previous error cleared; reconnect failed count reset" || got[0].Attrs["network"] != "Home" {
		t.Fatalf("got[0] = %+v", got[0])
	}
	if got[1].Level != "warn" || got[1].Msg != "handshake slow" || got[1].Attrs["age"] != "2m0s" {
		t.Fatalf("got[1] = %+v", got[1])
	}
	if got[2].Level != "error" || got[2].Msg != "tunnel dropped" || got[2].Attrs["err"] != "timeout" {
		t.Fatalf("got[2] = %+v", got[2])
	}
	for i, line := range got {
		if line.Time == "" {
			t.Fatalf("got[%d] has empty time", i)
		}
	}
}

func TestLogRingHandlesGroupsAttrsAndTimestamps(t *testing.T) {
	t.Parallel()
	r := daemon.NewLogRing(10)
	at := time.Date(2026, 12, 15, 9, 12, 1, 0, time.UTC)

	h := r.WithAttrs([]slog.Attr{
		slog.String("service", "lanroamd"),
		slog.Any("dyn", dynamicValuer{val: "resolved"}),
	}).WithGroup("net").WithAttrs([]slog.Attr{
		slog.String("name", "Home"),
	})

	rec := slog.NewRecord(at, slog.LevelDebug, "probe", 0)
	rec.AddAttrs(
		slog.Int("mtu", 1420),
		slog.Group("empty"),
		slog.Group("peer", slog.String("endpoint", "203.0.113.1:51820")),
		slog.Attr{},
	)
	if err := h.Handle(context.Background(), rec); err != nil {
		t.Fatal(err)
	}

	got := r.Lines()
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	want := ipc.LogLine{
		Time:  "09:12:01",
		Level: "debug",
		Msg:   "probe",
		Attrs: map[string]string{
			"service":           "lanroamd",
			"dyn":               "resolved",
			"net.name":          "Home",
			"net.mtu":           "1420",
			"net.peer.endpoint": "203.0.113.1:51820",
		},
	}
	if got[0].Time != want.Time || got[0].Level != want.Level || got[0].Msg != want.Msg || len(got[0].Attrs) != len(want.Attrs) {
		t.Fatalf("got %+v, want %+v", got[0], want)
	}
	for k, v := range want.Attrs {
		if got[0].Attrs[k] != v {
			t.Fatalf("attr %q = %q, want %q", k, got[0].Attrs[k], v)
		}
	}
	// Mutating the returned copy must not affect the ring.
	got[0].Attrs["service"] = "mutated"
	if r.Lines()[0].Attrs["service"] != "lanroamd" {
		t.Fatal("returned attrs shared with ring")
	}
}

func TestLogRingIsSafeForConcurrentWrites(t *testing.T) {
	t.Parallel()
	r := daemon.NewLogRing(50)
	l := slog.New(r)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			sub := l.With("worker", i)
			for j := range 25 {
				sub.Info("tick", "n", j)
			}
		})
	}
	wg.Wait()
	if got := len(r.Lines()); got != 50 {
		t.Fatalf("len = %d, want 50", got)
	}
}

func TestLogsEndpointReturnsTheRing(t *testing.T) {
	t.Parallel()
	ring := daemon.NewLogRing(10)
	e := newEnv(t, func(c *daemon.Config) { c.Logs = ring })
	at := time.Date(2026, 12, 15, 9, 12, 1, 0, time.UTC)
	rec := slog.NewRecord(at, slog.LevelWarn, "hello", 0)
	rec.AddAttrs(slog.String("network", "Home"))
	if err := ring.Handle(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	got, err := e.client.Logs(context.Background())
	if err != nil || len(got) != 1 || got[0].Msg != "hello" || got[0].Time != "09:12:01" || got[0].Level != "warn" || got[0].Attrs["network"] != "Home" {
		t.Fatalf("%+v %v", got, err)
	}
}
