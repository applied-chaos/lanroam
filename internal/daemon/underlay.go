package daemon

import (
	"cmp"
	"context"
	"net/netip"
	"time"
)

// Underlay is the physical network the Client is on, zero while offline. The tunnel's own interfaces never count, or
// each reconnect would look like a new network and reset its own backoff.
type Underlay struct {
	Interface       string
	Gateway, Source netip.Addr
}

func (u Underlay) defaultInterface() string { return cmp.Or(u.Interface, "none") }

func (d *Daemon) currentUnderlay(ctx context.Context) Underlay {
	if d.cfg.Underlay == nil {
		return Underlay{Interface: "unknown"}
	}
	return d.cfg.Underlay(ctx)
}

const (
	settleTime    = time.Second
	maxSettleTime = 3 * time.Second
)

// Debounce reports current once at the start, then after each burst of raw signals: when they pause for settleTime, or
// every maxSettleTime while they don't. A slow reader gets only the latest. It stops when ctx ends or raw closes.
func Debounce(ctx context.Context, raw <-chan struct{}, current func() Underlay) <-chan Underlay {
	out := make(chan Underlay, 1)
	go func() {
		out <- current()
		var settled, overdue <-chan time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-raw:
				if !ok {
					return
				}
				settled = time.After(settleTime)
				if overdue == nil {
					overdue = time.After(maxSettleTime)
				}
				continue
			case <-settled:
			case <-overdue:
			}
			settled, overdue = nil, nil
			u := current()
			select {
			case <-out:
			default:
			}
			out <- u
		}
	}()
	return out
}
