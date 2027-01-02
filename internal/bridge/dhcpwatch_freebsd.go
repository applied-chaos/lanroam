package bridge

import (
	"context"
	"log/slog"
	"time"
)

// DHCPWatcher records the DHCP servers on the host bridge's LAN ports; Remote bridge tunnel ports are not the LAN.
type DHCPWatcher struct {
	k          *FreeBSD
	hostBridge string
	ledger     *DHCPLedger
	tap        *bpfTap
}

func NewDHCPWatcher(hostBridge string, ledger *DHCPLedger) (*DHCPWatcher, error) {
	tap, err := openBPFTap(dhcpServerFilter())
	if err != nil {
		return nil, err
	}
	return &DHCPWatcher{k: NewFreeBSD(hostBridge, ExecRunner), hostBridge: hostBridge, ledger: ledger, tap: tap}, nil
}

func (w *DHCPWatcher) Close() { w.tap.close() }

// Run reads until ctx ends, then closes the watcher.
func (w *DHCPWatcher) Run(ctx context.Context) {
	defer w.Close()
	var at time.Time
	failures := rateLimit{every: time.Minute}
	for ctx.Err() == nil {
		if now := time.Now(); now.Sub(at) >= lanLookupInterval {
			at = now
			m, err := hostBridgeMembers(w.k, w.hostBridge)
			if err == nil {
				err = w.tap.watch(m.lan)
			}
			if err != nil {
				if ok, skipped := failures.allow(now); ok {
					slog.Warn("DHCP watcher: cannot watch the LAN ports", "err", err, "also_failed", skipped)
				}
			}
		}
		if f, ok := w.tap.next(lanLookupInterval); ok {
			if s, ok := ParseDHCPServer(f.b, time.Now()); ok {
				w.ledger.Observe(s)
			}
		}
	}
}
