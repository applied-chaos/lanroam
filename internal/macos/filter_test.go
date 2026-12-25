package macos_test

import (
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/macos"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const sessionAnchor = "com.apple/lanroam.session"

const blockNames = "block drop out quick proto { udp tcp } from any to any port { 53 5353 5355 137 }\n"

func TestFullModeBlocksNameLookupsOutsideTheTunnel(t *testing.T) {
	r := newRig(t)
	r.connect(plan.Full)
	want := `pass out quick on { lo0 feth100 feth101 } no state
pass out quick proto udp from any to 203.0.113.9 port 51820 no state
pass out quick on { awdl0 llw0 } from any to { fe80::/10 ff02::/16 } no state
` + blockNames
	if got := r.pf.anchors[sessionAnchor]; got != want {
		t.Fatalf("rules:\n%s\nwant:\n%s", got, want)
	}
	if len(r.pf.refs) != 1 {
		t.Fatalf("pf references: %v, want one", r.pf.refs)
	}
	if err := r.undoAll(); err != nil {
		t.Fatal(err)
	}
	if len(r.pf.anchors) != 0 || len(r.pf.refs) != 0 {
		t.Fatalf("left behind: rules %v, references %v", r.pf.anchors, r.pf.refs)
	}
}

func TestSubnetModeLeavesThePacketFilterAlone(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Subnet)
	s.Health(t.Context())
	if len(r.pf.anchors) != 0 || r.pf.issued != 0 {
		t.Fatalf("rules %v, %d references", r.pf.anchors, r.pf.issued)
	}
}

func TestAHomeLANWithoutDNSLeavesLocalDNSOpenUntilItOffersSome(t *testing.T) {
	r := newRig(t)
	r.sys.lease = strings.Replace(getpacket, "domain_name_server (ip_mult): {192.168.160.1, 1.1.1.1}\n", "", 1)
	s := r.connect(plan.Full)
	if got, want := r.pf.anchors[sessionAnchor], strings.Replace(blockNames, "53 ", "", 1); !strings.HasSuffix(got, want) {
		t.Fatalf("rules:\n%s\nwant them to end:\n%s", got, want)
	}
	r.sys.lease = getpacket
	s.Health(t.Context())
	if got := r.pf.anchors[sessionAnchor]; !strings.HasSuffix(got, blockNames) {
		t.Fatalf("DNS still open:\n%s", got)
	}
}

func TestUnblockingAfterAReconnectKeepsTheSessionsRules(t *testing.T) {
	r := newRig(t)
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil {
		t.Fatal(err)
	}
	r.connect(plan.Full)
	if err := r.b.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r.pf.anchors[holdAnchor] != "" || r.pf.anchors[sessionAnchor] == "" || len(r.pf.refs) != 1 {
		t.Fatalf("rules %v, references %v", r.pf.anchors, r.pf.refs)
	}
}

func TestTheNextStartRemovesACrashedSessionsRulesWithoutTheJournal(t *testing.T) {
	r := newRig(t)
	r.connect(plan.Full)
	r.b = &macos.Backend{Runner: r.pf}
	if err := r.b.Release(t.Context()); err != nil || len(r.pf.anchors) != 0 {
		t.Fatalf("rules %v, %v", r.pf.anchors, err)
	}
	if err := r.undoAll(); err != nil || len(r.pf.refs) != 0 {
		t.Fatalf("references %v, %v", r.pf.refs, err)
	}
}

func TestFullModeFailsWhenPFIgnoresOurRules(t *testing.T) {
	r := newRig(t)
	r.pf.main = "pass all flags any\n"
	_, err := r.b.Connect(t.Context(), r.spec(plan.Full))
	if err == nil {
		t.Fatal("connected with rules that are never evaluated")
	}
	for _, part := range []string{`anchor "com.apple/*"`, "/etc/pf.conf", "Subnet mode"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("%q does not mention %s", err, part)
		}
	}
	if err := r.undoAll(); err != nil || len(r.pf.refs) != 0 {
		t.Fatalf("references %v, %v", r.pf.refs, err)
	}
}

func TestHealthRestoresTheRulesOrReportsTheSessionLost(t *testing.T) {
	r := newRig(t)
	s := r.connect(plan.Full)
	r.pf.anchors, r.pf.refs = map[string]string{}, nil // another program ran pfctl -F all and pfctl -d
	if h := s.Health(t.Context()); h.State != daemon.SessionConnected || r.pf.anchors[sessionAnchor] == "" || len(r.pf.refs) != 1 {
		t.Fatalf("%s %s, rules %v, references %v", h.State, h.Reason, r.pf.anchors, r.pf.refs)
	}
	r.pf.main = "pass all flags any\n"
	if h := s.Health(t.Context()); h.State != daemon.SessionLost {
		t.Fatalf("%s while pf ignores the rules", h.State)
	}
}
