package bridge

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type retryLog struct {
	slog.Handler
	waits chan time.Duration
}

func (retryLog) Enabled(context.Context, slog.Level) bool { return true }

func (h retryLog) Handle(_ context.Context, r slog.Record) error {
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "retry_in" {
			h.waits <- a.Value.Duration()
		}
		return true
	})
	return nil
}

func TestReconnectLogsTheWaitItThenTakes(t *testing.T) {
	const retry, retryMax = 10 * time.Millisecond, 40 * time.Millisecond
	var dials atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dials.Add(1) != 4 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		time.Sleep(3 * retryMax)
		_ = c.CloseNow()
	}))
	defer srv.Close()
	log := retryLog{slog.DiscardHandler, make(chan time.Duration, 100)}
	s, _ := newApplySyncer(t, func(c *SyncConfig) {
		c.AdminURL, c.Retry, c.RetryMax, c.Log = srv.URL, retry, retryMax, slog.New(log)
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.wsLoop(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for i, want := range []time.Duration{retry, 2 * retry, retryMax, retry, 2 * retry} {
		if got := <-log.waits; got != want {
			t.Fatalf("failure %d logged a wait of %s, want %s", i+1, got, want)
		}
	}
}
