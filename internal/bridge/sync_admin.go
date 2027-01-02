package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/applied-chaos/lanroam/internal/clock"
	"github.com/applied-chaos/lanroam/internal/syncproto"
)

func (s *Syncer) wsLoop(ctx context.Context) error {
	backoff := s.cfg.Retry
	for ctx.Err() == nil {
		start := time.Now()
		err := s.wsSession(ctx)
		if errors.Is(err, ErrRevoked) {
			return err
		}
		if ctx.Err() != nil {
			return nil //nolint:nilerr // stopping is not a failure
		}
		if time.Since(start) > s.cfg.RetryMax {
			backoff = s.cfg.Retry
		}
		s.log.Warn("admin WebSocket down; polling until it returns", "err", err, "retry_in", backoff)
		if clock.Sleep(ctx, backoff) != nil {
			return nil //nolint:nilerr // stopping is not a failure
		}
		backoff = min(backoff*2, s.cfg.RetryMax)
	}
	return nil
}

func (s *Syncer) wsSession(ctx context.Context) error {
	dialCtx, cancelDial := context.WithTimeout(ctx, 15*time.Second)
	conn, resp, err := websocket.Dial(dialCtx, strings.TrimRight(s.cfg.AdminURL, "/")+syncproto.WSPath, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + s.cfg.Credential}},
	})
	cancelDial()
	if err != nil {
		if resp != nil {
			defer func() { _ = resp.Body.Close() }()
			// The library leaves at most 1 KiB of the body, already read.
			if body, rerr := io.ReadAll(resp.Body); rerr == nil && revoked(resp, body) {
				return ErrRevoked
			}
		}
		return err
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(4 << 20)

	hello, err := syncproto.Frame(syncproto.TypeHello, s.hello())
	if err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	if err := writeTimeout(ctx, conn, hello); err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	s.wsUp.Store(true) // before wsSessions, so a poll that sees the new session also sees it is up
	s.wsSessions.Add(1)
	defer s.wsUp.Store(false)
	s.log.Info("connected to Admin", "protocol_version", s.cfg.ProtocolVersion)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	kick := make(chan struct{}, 1)
	readErr := make(chan error, 1)
	readDone := make(chan struct{})
	go func() { defer close(readDone); readErr <- s.readFrames(ctx, conn, kick) }()
	defer func() { cancel(); _ = conn.CloseNow(); <-readDone }()

	tick := time.NewTicker(s.cfg.StatusInterval)
	defer tick.Stop()
	var loopChanged <-chan struct{}
	if s.cfg.Loop != nil {
		loopChanged = s.cfg.Loop.Changed()
	}
	for {
		select {
		case err := <-readErr:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-kick:
		case <-loopChanged:
		case <-tick.C:
			pctx, cancelPing := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Ping(pctx)
			cancelPing()
			if err != nil {
				return fmt.Errorf("ping: %w", err)
			}
		}
		b, err := syncproto.Frame(syncproto.TypeStatus, s.status())
		if err != nil {
			return fmt.Errorf("status: %w", err)
		}
		if err := writeTimeout(ctx, conn, b); err != nil {
			return fmt.Errorf("status: %w", err)
		}
	}
}

func (s *Syncer) readFrames(ctx context.Context, conn *websocket.Conn, kick chan<- struct{}) error {
	for {
		_, b, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		f, err := syncproto.Decode(b)
		if err != nil {
			return err
		}
		switch f.Type {
		case syncproto.TypeState:
			s.applyState(f.Data)
			select {
			case kick <- struct{}{}:
			default:
			}
		case syncproto.TypeError:
			var e syncproto.Error
			_ = json.Unmarshal(f.Data, &e)
			s.log.Error("Admin rejected this Bridge", "message", e.Message)
			return fmt.Errorf("admin: %s", e.Message)
		default:
			s.log.Warn("ignoring unknown frame from Admin", "type", f.Type)
		}
	}
}

func writeTimeout(ctx context.Context, c *websocket.Conn, b []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.Write(ctx, websocket.MessageText, b)
}

func (s *Syncer) pollLoop(ctx context.Context) error {
	t := time.NewTicker(s.cfg.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		session := s.wsSessions.Load()
		if s.wsUp.Load() {
			continue
		}
		if err := s.pollOnce(ctx, session); errors.Is(err, ErrRevoked) {
			return err
		} else if err != nil && ctx.Err() == nil {
			s.log.Warn("admin poll failed; keeping the cached state", "err", err)
		}
	}
}

func (s *Syncer) pollOnce(ctx context.Context, session uint64) error {
	raw, err := s.adminDo(ctx, http.MethodGet, "/bridge/state?protocol_version="+strconv.Itoa(s.cfg.ProtocolVersion), nil)
	if err != nil {
		return err
	}
	s.applyStateFrom(raw, session)
	body, err := json.Marshal(s.status())
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	_, err = s.adminDo(ctx, http.MethodPost, "/bridge/status", body)
	return err
}

// adminDo calls the Admin API with the Bridge credential.
func (s *Syncer) adminDo(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, apiURL(s.cfg.AdminURL, path), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.Credential)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	switch {
	case revoked(resp, out):
		return nil, ErrRevoked
	case resp.StatusCode >= 300:
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(out, &e)
		s.log.Error("Admin rejected request", "path", path, "status", resp.StatusCode, "message", e.Message)
		return nil, fmt.Errorf("%s %s: status %d: %s", method, path, resp.StatusCode, e.Message)
	}
	return out, nil
}
