package bridge

import (
	"context"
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
	tap, err := newBPFTap(dhcpServerFilter())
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
	for ctx.Err() == nil {
		if now := time.Now(); now.Sub(at) >= lanLookupInterval {
			at = now
			if _, lan, _, err := hostBridgeMembers(w.k, w.hostBridge); err == nil {
				_ = w.tap.watch(lan)
			}
		}
		if f, ok := w.tap.next(lanLookupInterval); ok {
			if s, ok := ParseDHCPServer(f.b, time.Now()); ok {
				w.ledger.Observe(s)
			}
		}
	}
}
