//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/applied-chaos/lanroam/internal/journal"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// silencedLink is an interface whose DNS servers the session took from systemd-resolved.
type silencedLink struct {
	id    uint64 // journal entry
	fixes plan.Repairs
}

// resolvectlTimeout is well under D-Bus's own 25s, so that a stuck systemd-resolved does not hold up disconnecting.
const resolvectlTimeout = 5 * time.Second

func runResolvectl(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, resolvectlTimeout, errors.New("systemd-resolved does not answer"))
	defer cancel()
	out, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput()
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
		return "", fmt.Errorf("resolvectl %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

var linkLine = regexp.MustCompile(`^Link \d+ \((.+?)\):(.*)$`)

// parseLinks reads the values resolvectl prints for each interface. Long lists continue on indented lines.
func parseLinks(out string) map[string][]string {
	vals, cur := map[string][]string{}, ""
	for line := range strings.Lines(out) {
		line = strings.TrimRight(line, "\n")
		if m := linkLine.FindStringSubmatch(line); m != nil {
			cur, line = m[1], m[2]
		} else if !strings.HasPrefix(line, " ") {
			cur = ""
		}
		if cur != "" {
			vals[cur] = append(vals[cur], strings.Fields(line)...)
		}
	}
	return vals
}

// silenceLinks takes the DNS servers from every interface outside the tunnel, or systemd-resolved would send names under
// a local network's search domains there: the most specific domain wins.
func (s *session) silenceLinks(ctx context.Context) (contested bool, err error) {
	out, err := runResolvectl(ctx, "dns")
	if err != nil {
		return false, err
	}
	servers := parseLinks(out)
	if len(servers[VXLANInterface]) == 0 {
		if err := resolvectl(ctx, *s.dns.want); err != nil {
			return false, err
		}
	}
	links, err := s.localLinks()
	if err != nil {
		return false, err
	}
	var errs []error
	for _, l := range links {
		if l.role != linkOutside || len(servers[l.name]) == 0 {
			continue
		}
		if s.dns.links == nil {
			s.dns.links = map[string]*silencedLink{}
		}
		sl := s.dns.links[l.name]
		if sl == nil {
			sl = &silencedLink{}
			s.dns.links[l.name] = sl
		}
		if !sl.fixes.Allow(time.Now()) {
			contested = true
			continue
		}
		errs = append(errs, s.silence(ctx, l.name, servers[l.name], sl))
	}
	return contested, errors.Join(errs...)
}

func (s *session) silence(ctx context.Context, dev string, servers []string, sl *silencedLink) error {
	args := map[string]string{"dev": dev, "dns": strings.Join(servers, " ")}
	for _, setting := range []string{"domain", "default-route"} {
		out, err := runResolvectl(ctx, setting, dev)
		if err != nil {
			return err
		}
		args[setting] = strings.Join(parseLinks(out)[dev], " ")
	}
	id, err := s.spec.Journal.Record(journal.Op{Kind: string(opLinkDNS), Network: s.spec.Network, Args: args})
	if err != nil {
		return err
	}
	old := sl.id
	sl.id = id
	if old != 0 {
		if err := s.spec.Journal.Complete(old); err != nil {
			return err
		}
	}
	_, err = runResolvectl(ctx, "dns", dev, "")
	return err
}

// undoLinkDNS gives an interface its DNS settings back, unless something has set newer ones since.
func (b *Backend) undoLinkDNS(ctx context.Context, a map[string]string) error {
	dev := a["dev"]
	if dev == "" || a["dns"] == "" {
		return errors.New("journal linkdns lacks dev or dns")
	}
	l, err := netlink.LinkByName(dev)
	if errors.As(err, new(netlink.LinkNotFoundError)) || b.dnsMode() != DNSResolved {
		return nil
	}
	if err != nil {
		return err
	}
	if networkdManages(l.Attrs().Index) {
		_, err := runResolvectl(ctx, "revert", dev)
		return err
	}
	out, err := runResolvectl(ctx, "dns", dev)
	if err != nil || len(parseLinks(out)[dev]) > 0 {
		return err
	}
	domains := strings.Fields(a["domain"])
	if len(domains) == 0 {
		domains = []string{""}
	}
	cmds := [][]string{append([]string{"domain", dev}, domains...)}
	if a["default-route"] != "" {
		cmds = append(cmds, []string{"default-route", dev, a["default-route"]})
	}
	// The servers go last: a retry after a crash stops at the check above once they are there.
	for _, c := range append(cmds, append([]string{"dns", dev}, strings.Fields(a["dns"])...)) {
		if _, err := runResolvectl(ctx, c...); err != nil {
			return err
		}
	}
	return nil
}

// networkdManages reports whether systemd-networkd holds the link's DNS settings, which "revert" then takes from its lease.
func networkdManages(index int) bool {
	b, err := os.ReadFile(filepath.Join("/run/systemd/netif/links", strconv.Itoa(index)))
	return err == nil && !strings.Contains(string(b), "ADMIN_STATE=unmanaged")
}
