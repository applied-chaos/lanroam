package macos

import (
	"context"
	"fmt"
	"strings"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// sessionAnchor sorts after holdAnchor, so while reconnecting the hold's exceptions decide first.
const sessionAnchor = "com.apple/lanroam.session"

// sessionRules keep name lookups in the tunnel: DNS, multicast DNS, LLMNR and NetBIOS.
func (s *session) sessionRules() string {
	names := "53 5353 5355 137"
	if s.localDNS {
		names = "5353 5355 137"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "pass out quick on { lo0 %s %s } no state\n", hostIface, peerIface)
	ep := s.cfg.Endpoint
	fmt.Fprintf(&b, "pass out quick proto udp from any to %s port %d no state\n", ep.Addr().Unmap().WithZone(""), ep.Port())
	// AirDrop's own radio link to nearby Apple devices, which no router can use.
	b.WriteString("pass out quick on { awdl0 llw0 } from any to { fe80::/10 ff02::/16 } no state\n")
	fmt.Fprintf(&b, "block drop out quick proto { udp tcp } from any to any port { %s }\n", names)
	return b.String()
}

// applyFilter also puts back rules another program removed, as each health check calls it.
func (s *session) applyFilter(ctx context.Context) error {
	if s.spec.Mode != plan.Full {
		return nil
	}
	if s.filterID == 0 {
		id, err := s.spec.Journal.Record(journal.Op{Kind: string(opFilter), Network: s.spec.Network})
		if err != nil {
			return err
		}
		s.filterID = id
	}
	s.b.filtering.Store(true)
	if err := s.b.loadRules(ctx, sessionAnchor, s.sessionRules(), &s.pf, s.spec.Journal, s.spec.Network); err != nil {
		return fmt.Errorf("keep traffic in the tunnel: %w", err)
	}
	return nil
}

func (b *Backend) flushSessionRules(ctx context.Context) error {
	if _, err := b.Runner.Run(ctx, "", cmdPfctl, "-a", sessionAnchor, "-F", "rules"); err != nil {
		return err
	}
	b.filtering.Store(false)
	return nil
}
