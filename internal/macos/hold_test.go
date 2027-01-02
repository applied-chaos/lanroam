package macos_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/macos"
)

const altq = "No ALTQ support in kernel\nALTQ related functions disabled\n"

// pf fakes pfctl; its output is as macOS 26 prints it.
type pf struct {
	*system
	main    string // the main ruleset
	anchors map[string]string
	refs    []string
	issued  int
}

func newPF(r *rig) *pf {
	return &pf{system: r.sys, main: "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n", anchors: map[string]string{}}
}

func (p *pf) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	if name != "/sbin/pfctl" {
		return p.system.Run(ctx, stdin, name, args...)
	}
	for prefix, out := range p.fail {
		if strings.HasPrefix("/sbin/pfctl "+strings.Join(args, " "), prefix) {
			return out, errors.New("exit status 1")
		}
	}
	switch cmd := strings.Join(args, " "); {
	case cmd == "-E":
		p.issued++
		p.refs = append(p.refs, fmt.Sprint(1000+p.issued))
		return altq + "pf enabled\nToken : " + p.refs[len(p.refs)-1] + "\n", nil
	case args[0] == "-X" && len(p.refs) == 0:
		return altq + "pfctl: pf not enabled\n", errors.New("exit status 1")
	case args[0] == "-X":
		i := slices.Index(p.refs, args[1])
		if i < 0 {
			return altq + "pfctl: pf: token invalid\n", errors.New("exit status 1")
		}
		p.refs = slices.Delete(p.refs, i, i+1)
		return altq + "disable request successful\n", nil
	case cmd == "-s info":
		if len(p.refs) == 0 {
			return altq + "Status: Disabled                              Debug: Urgent\n", nil
		}
		return altq + "Status: Enabled for 0 days 00:00:03           Debug: Urgent\n", nil
	case cmd == "-s rules":
		return altq + p.main, nil
	case args[0] == "-a" && args[2] == "-f":
		p.anchors[args[1]] = stdin
		return altq, nil
	case args[0] == "-a" && args[2] == "-F":
		delete(p.anchors, args[1])
		return altq + "rules cleared\n", nil
	default:
		return "", fmt.Errorf("unexpected pfctl %s", cmd)
	}
}

func (p *pf) flush() { clear(p.anchors) }

const holdAnchor = "com.apple/lanroam.hold"

var reconnecting = daemon.Hold{
	Bridge:      netip.MustParseAddrPort("203.0.113.9:51820"),
	Admin:       []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::5]:443")},
	Nameservers: []netip.AddrPort{netip.MustParseAddrPort("[fe80::1%en0]:53")},
}

func TestHoldBlocksAllButReconnecting(t *testing.T) {
	r := newRig(t)
	p := r.pf
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil {
		t.Fatal(err)
	}
	want := `pass out quick on { lo0 feth100 feth101 } no state
pass out quick inet proto udp from any port 68 to any port 67 no state
pass out quick inet6 proto udp from any port 546 to any port 547 no state
pass out quick inet6 proto icmp6 all icmp6-type { 131, 133, 135, 136, 143 } no state allow-opts
pass out quick proto udp from any to 203.0.113.9 port 51820 no state
pass out quick proto tcp from any to 2001:db8::5 port 443 user root no state
pass out quick proto { udp tcp } from any to fe80::1 port 53 user root no state
block drop out quick all
`
	if got := p.anchors[holdAnchor]; got != want {
		t.Fatalf("rules:\n%s\nwant:\n%s", got, want)
	}
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil || p.issued != 1 {
		t.Fatalf("a repeated block took %d pf references, %v", p.issued, err)
	}
	p.refs = nil // another program ran pfctl -d, which ends every reference
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil || len(p.refs) != 1 {
		t.Fatalf("pf was not enabled again: %v, %v", p.refs, err)
	}
	for range 2 {
		if err := r.b.Release(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(p.anchors) != 0 || len(p.refs) != 0 || len(r.j.Pending()) != 0 {
		t.Fatalf("left behind: rules %v, references %v, journal %v", p.anchors, p.refs, r.j.Pending())
	}
}

func TestAnotherProgramsPFReferenceIsKept(t *testing.T) {
	r := newRig(t)
	p := r.pf
	p.refs = []string{"77"}
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil {
		t.Fatal(err)
	}
	if err := r.b.Release(t.Context()); err != nil || !slices.Equal(p.refs, []string{"77"}) {
		t.Fatalf("references %v, %v", p.refs, err)
	}
}

func TestACrashWhileBlockedIsCleanedUpAtTheNextStart(t *testing.T) {
	r := newRig(t)
	p := r.pf
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil {
		t.Fatal(err)
	}
	r.b = &macos.Backend{Runner: p}
	if err := r.b.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(p.anchors) != 0 {
		t.Fatalf("still blocked: %v", p.anchors)
	}
	if err := r.undoAll(); err != nil || len(p.refs) != 0 {
		t.Fatalf("references %v, %v", p.refs, err)
	}
}

func TestARebootAfterACrashDoesNotStopTheNextStart(t *testing.T) {
	r := newRig(t)
	p := r.pf
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil {
		t.Fatal(err)
	}
	p.anchors, p.refs = map[string]string{}, nil // a reboot turns pf off
	r.b = &macos.Backend{Runner: p}
	if err := errors.Join(r.b.Release(t.Context()), r.undoAll()); err != nil {
		t.Fatal(err)
	}
}

// systemDNS is what `scutil --dns` prints on a network with these servers.
func systemDNS(servers ...string) string {
	out := "DNS configuration\n\nresolver #" + "1\n"
	for i, s := range servers {
		out += fmt.Sprintf("  nameserver[%d] : %s\n", i, s)
	}
	return out + "  if_index : 15 (en0)\n"
}

func TestHoldFailsWhenPFIgnoresOurRules(t *testing.T) {
	for name, main := range map[string]string{
		"only the scrub anchor":    "scrub-anchor \"com.apple/*\" all fragment reassemble\npass all flags any\n",
		"anchor for one interface": "anchor \"com.apple/*\" on en5 all\n",
		"traffic passed before it": "pass out quick all flags S/SA keep state\nanchor \"com.apple/*\" all\n",
		"a bare quick rule first":  "pass out quick\nanchor \"com.apple/*\" all\n",
		"all but loopback passed":  "pass quick on ! lo0 all flags S/SA keep state\nanchor \"com.apple/*\" all\n",
		"another interface passed": "pass quick on en0 from any to lo0 flags S/SA keep state\nanchor \"com.apple/*\" all\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			p := r.pf
			p.main = main
			if err := r.b.Hold(t.Context(), reconnecting, r.j); err == nil {
				t.Fatal("claimed to block with rules that are never evaluated")
			}
			if p.issued != 0 || len(p.anchors) != 0 {
				t.Fatalf("pf was changed first: %d references, rules %v", p.issued, p.anchors)
			}
		})
	}
}

func TestHoldWorksBesideRulesThatDecideNothingOfOurs(t *testing.T) {
	for name, rule := range map[string]string{
		"loopback passed":     "pass quick on lo0 all flags S/SA keep state",
		"loopback passed out": "pass out quick on lo0 all no state",
		"not a quick rule":    "pass out all flags S/SA keep state label \"quick\"",
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.pf.main = rule + "\n" + r.pf.main
			if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil || r.pf.anchors[holdAnchor] == "" {
				t.Fatalf("%v, rules %v", err, r.pf.anchors)
			}
		})
	}
}

func TestAFailedHoldLeavesPFAsItWas(t *testing.T) {
	for _, step := range []string{"-a " + holdAnchor + " -f", "-s info", "-E", "-s rules"} {
		t.Run(step, func(t *testing.T) {
			r := newRig(t)
			r.sys.fail["/sbin/pfctl "+step] = "pfctl: failed"
			if err := r.b.Hold(t.Context(), reconnecting, r.j); err == nil {
				t.Fatal("the failure was not reported")
			}
			if len(r.pf.anchors) != 0 || len(r.pf.refs) != 0 || len(r.j.Pending()) != 0 {
				t.Fatalf("left behind: rules %v, references %v, journal %v", r.pf.anchors, r.pf.refs, r.j.Pending())
			}
		})
	}
}

func TestAPFReferenceThatCannotBeJournalledIsGivenBack(t *testing.T) {
	r := newRig(t)
	if err := r.j.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err == nil {
		t.Fatal("the failure was not reported")
	}
	if r.pf.issued != 1 || len(r.pf.refs) != 0 || len(r.pf.anchors) != 0 {
		t.Fatalf("%d references issued, left behind: %v, rules %v", r.pf.issued, r.pf.refs, r.pf.anchors)
	}
}

func TestAFailedRefreshKeepsTheBlock(t *testing.T) {
	r := newRig(t)
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err != nil {
		t.Fatal(err)
	}
	held := r.pf.anchors[holdAnchor]
	r.sys.fail["/sbin/pfctl -s info"] = "pfctl: failed"
	if err := r.b.Hold(t.Context(), reconnecting, r.j); err == nil {
		t.Fatal("the failure was not reported")
	}
	if r.pf.anchors[holdAnchor] != held || len(r.pf.refs) != 1 {
		t.Fatalf("the failure opened the block: rules %v, references %v", r.pf.anchors, r.pf.refs)
	}
}

type dnsConfig struct{ out string }

func (d dnsConfig) Run(context.Context, string, string, ...string) (string, error) { return d.out, nil }

func TestNameserversAreThePhysicalNetworks(t *testing.T) {
	config := strings.ReplaceAll(`DNS configuration

resolver @1
  search domain[0] : example.com
  nameserver[0] : 192.0.2.1
  nameserver[1] : 127.0.0.1
  if_index : 15 (en0)

resolver @2
  domain   : local
  options  : mdns
  timeout  : 5

resolver @3
  domain   : corp.example
  nameserver[0] : 10.9.9.9

DNS configuration (for scoped queries)

resolver @1
  nameserver[0] : 192.0.2.1
  nameserver[1] : fe80::1%en0
  if_index : 15 (en0)

resolver @2
  nameserver[0] : 192.168.160.1
  if_index : 20 (feth100)
`, "@", "#")
	b := &macos.Backend{Runner: dnsConfig{config}}
	if got, want := fmt.Sprint(b.Nameservers(t.Context())), "[192.0.2.1:53 [fe80::1%en0]:53]"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
