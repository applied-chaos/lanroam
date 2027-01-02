package macos

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

const (
	cmdPfctl     = "/sbin/pfctl"
	parentAnchor = `anchor "com.apple/*" all`
)

// anchor is a pf anchor the Client owns. Only one listed here can be loaded, and Release clears every one.
type anchor int

const (
	holdAnchor anchor = iota
	sessionAnchor
	anchorCount
)

// anchors are under com.apple because the system's own rules already evaluate every anchor there. The session's sorts
// after the hold's, so while reconnecting the hold's exceptions decide first.
var anchors = [anchorCount]string{holdAnchor: "com.apple/lanroam.hold", sessionAnchor: "com.apple/lanroam.session"}

// pfRef is a reference that keeps pf enabled for one of our anchors.
type pfRef struct {
	token     string
	journal   *journal.Journal
	journalID uint64
}

// alwaysOpen is what every rule set lets out first: our own interfaces, DHCP and neighbour discovery.
var alwaysOpen = "pass out quick on { lo0 " + hostIface + " " + peerIface + " } no state\n" + `pass out quick inet proto udp from any port 68 to any port 67 no state
pass out quick inet6 proto udp from any port 546 to any port 547 no state
pass out quick inet6 proto icmp6 all icmp6-type { ` + neighbourDiscovery() + ` } no state allow-opts
`

func neighbourDiscovery() string {
	types := make([]string, len(plan.NeighbourDiscovery))
	for i, t := range plan.NeighbourDiscovery {
		types[i] = strconv.Itoa(int(t))
	}
	return strings.Join(types, ", ")
}

// holdRules are evaluated first to last, and each decides at once. "no state" stops an exception outliving its rule.
func holdRules(h daemon.Hold) string {
	var b strings.Builder
	b.WriteString(alwaysOpen)
	to := func(protos string, ep netip.AddrPort, user string) {
		fmt.Fprintf(&b, "pass out quick proto %s from any to %s port %d%s no state\n", protos, ep.Addr().Unmap().WithZone(""), ep.Port(), user)
	}
	if h.Bridge.IsValid() {
		to("udp", h.Bridge, "")
	}
	for _, a := range h.Admin {
		to("tcp", a, " user root")
	}
	for _, n := range h.Nameservers {
		to("{ udp tcp }", n, " user root")
	}
	b.WriteString("block drop out quick all\n")
	return b.String()
}

// Hold implements daemon.OS.
func (b *Backend) Hold(ctx context.Context, h daemon.Hold, j *journal.Journal) error {
	return b.loadRules(ctx, holdAnchor, holdRules(h), &b.pf, j, "")
}

// loadRules replaces an anchor's rules and fails unless pf is evaluating them. A first load that fails leaves nothing
// behind. A later one keeps the rules already there, as removing them would open what they block.
func (b *Backend) loadRules(ctx context.Context, a anchor, rules string, ref *pfRef, j *journal.Journal, network string) (err error) {
	main, err := b.Runner.Run(ctx, "", cmdPfctl, "-s", "rules")
	if err != nil {
		return err
	}
	if !evaluatesAnchor(main) {
		return errors.New(`the line anchor "com.apple/*" is missing from /etc/pf.conf, or a rule before it decides first; restore it, or use Subnet mode`)
	}
	if ref.token == "" {
		defer func() {
			if err != nil {
				undo := context.WithoutCancel(ctx)
				err = errors.Join(err, b.flushRules(undo, a), b.releasePF(undo, ref))
			}
		}()
	}
	if _, err := b.Runner.Run(ctx, rules, cmdPfctl, "-a", anchors[a], "-f", "-"); err != nil {
		return err
	}
	info, err := b.Runner.Run(ctx, "", cmdPfctl, "-s", "info")
	if err != nil {
		return err
	}
	if ref.token == "" || !strings.Contains(info, "Status: Enabled") {
		return b.enablePF(ctx, ref, j, network)
	}
	return nil
}

// evaluatesAnchor is false when the main rules lack the anchor, or a quick rule may decide before it.
func evaluatesAnchor(main string) bool {
	for line := range strings.Lines(main) {
		line = strings.TrimSpace(line)
		if line == parentAnchor {
			return true
		}
		if passesQuickly(strings.Fields(line)) {
			return false
		}
	}
	return false
}

// passesQuickly ignores rules for loopback alone, which our rules let through as well.
func passesQuickly(rule []string) bool {
	if len(rule) == 0 || rule[0] != "pass" || !slices.Contains(rule, "quick") {
		return false
	}
	on := slices.Index(rule, "on")
	return on < 0 || on+1 == len(rule) || rule[on+1] != "lo0"
}

var pfToken = regexp.MustCompile(`Token : (\d+)`)

func (b *Backend) enablePF(ctx context.Context, ref *pfRef, j *journal.Journal, network string) error {
	if err := b.releasePF(ctx, ref); err != nil {
		return err
	}
	out, err := b.Runner.Run(ctx, "", cmdPfctl, "-E")
	if err != nil {
		return err
	}
	m := pfToken.FindStringSubmatch(out)
	if m == nil {
		return fmt.Errorf("pfctl -E gave no token: %s", strings.TrimSpace(out))
	}
	// Only known now, so a crash in between leaves pf on, with the system's own rules.
	id, err := j.Record(journal.Op{Kind: string(opPF), Network: network, Args: map[string]string{"token": m[1]}})
	if err != nil {
		_, xerr := b.Runner.Run(context.WithoutCancel(ctx), "", cmdPfctl, "-X", m[1])
		return errors.Join(err, xerr)
	}
	*ref = pfRef{token: m[1], journal: j, journalID: id}
	return nil
}

func (b *Backend) releasePF(ctx context.Context, ref *pfRef) error {
	if ref.token == "" {
		return nil
	}
	if err := b.Undo(ctx, journal.Op{Kind: string(opPF), Args: map[string]string{"token": ref.token}}); err != nil {
		return err
	}
	old := *ref
	*ref = pfRef{}
	return old.journal.Complete(old.journalID)
}

func (b *Backend) flushRules(ctx context.Context, a anchor) error {
	_, err := b.Runner.Run(ctx, "", cmdPfctl, "-a", anchors[a], "-F", "rules")
	return err
}

// Release implements daemon.OS. With no session filtering, any other rules were left by a crash and go too.
func (b *Backend) Release(ctx context.Context) error {
	var errs []error
	for a := range anchors {
		if anchor(a) == holdAnchor || !b.filtering.Load() {
			errs = append(errs, b.flushRules(ctx, anchor(a)))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return b.releasePF(ctx, &b.pf)
}

// Nameservers implements daemon.OS.
func (b *Backend) Nameservers(ctx context.Context) []netip.AddrPort {
	out, err := b.Runner.Run(ctx, "", cmdScutil, "--dns")
	if err != nil {
		return nil
	}
	return parseNameservers(out)
}

var nameserverLine = regexp.MustCompile(`(?m)^\s*nameserver\[\d+\] : (\S+)`)

// parseNameservers reads `scutil --dns`, skipping resolvers for one domain only and our own interface's.
func parseNameservers(out string) []netip.AddrPort {
	var found []netip.AddrPort
	for _, r := range strings.Split(out, "resolver #")[1:] {
		if strings.Contains(r, "\n  domain ") || strings.Contains(r, "("+hostIface+")") {
			continue
		}
		for _, m := range nameserverLine.FindAllStringSubmatch(r, -1) {
			a, err := netip.ParseAddr(m[1])
			if s := netip.AddrPortFrom(a, 53); err == nil && !a.IsLoopback() && !slices.Contains(found, s) {
				found = append(found, s)
			}
		}
	}
	return found
}
