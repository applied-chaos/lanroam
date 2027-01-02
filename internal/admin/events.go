package admin

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

// streamSilence is well past Admin's keepalive, so a quiet stream this old has lost its connection.
const streamSilence = 75 * time.Second

// Follow holds an event stream open and calls changed when Admin says something about the Device changed, once as it opens.
// It returns when the stream ends; nil means Admin closed it.
func (c *Client) Follow(ctx context.Context, access string, changed func()) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	silent := time.AfterFunc(streamSilence, func() { cancel(errors.New("the update stream went quiet")) })
	defer silent.Stop()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/client/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Accept", "text/event-stream")
	if c.version != "" {
		req.Header.Set("X-Client-Version", c.version)
	}
	// The usual client's timeout covers the whole reply, which here never ends.
	resp, err := (&http.Client{Transport: c.http.Transport, CheckRedirect: keepRedirect}).Do(req)
	if err != nil {
		return causeOf(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return causeOf(ctx, answerError(resp))
	}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		silent.Reset(streamSilence)
		if strings.TrimSpace(sc.Text()) == "event: changed" {
			changed()
		}
	}
	return causeOf(ctx, sc.Err())
}

func causeOf(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); err != nil && cause != nil {
		return cause
	}
	return err
}
