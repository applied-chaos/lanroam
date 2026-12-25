//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/applied-chaos/lanroam/internal/atomicfile"
	"github.com/applied-chaos/lanroam/internal/dhcp"
	"github.com/applied-chaos/lanroam/internal/plan"
)

// DNSMode picks how DNS is applied.
type DNSMode string

const (
	DNSAuto       DNSMode = ""
	DNSResolved   DNSMode = "resolved"
	DNSResolvConf DNSMode = "resolvconf"
)

func (b *Backend) dnsMode() DNSMode {
	if b.DNS != DNSAuto {
		return b.DNS
	}
	if _, err := os.Stat("/run/systemd/resolve/io.systemd.Resolve"); err == nil {
		if _, err := exec.LookPath("resolvectl"); err == nil {
			return DNSResolved
		}
	}
	return DNSResolvConf
}

func (s *session) applyDNS(ctx context.Context, d plan.DNS) error {
	if s.b.dnsMode() == DNSResolved {
		return resolvectl(ctx, d)
	}
	return s.resolvConf(d)
}

// followDNS takes up a DNS server the LAN first offers after connect.
func (s *session) followDNS(ctx context.Context, l dhcp.Lease) {
	if !s.localDNS || len(l.DNS) == 0 {
		return
	}
	if err := s.applyDNS(ctx, *plan.DNSFor(s.spec.Mode, toPlanLease(l))); err != nil {
		slog.Warn("cannot send names to LAN DNS", "err", err)
		return
	}
	s.localDNS = false
}

func resolvectl(ctx context.Context, d plan.DNS) error {
	servers := make([]string, len(d.Servers))
	for i, a := range d.Servers {
		servers[i] = a.String()
	}
	domains := d.Domains
	if d.Primary {
		domains = append([]string{"~."}, d.Search...)
	} else {
		domains = routingDomains(domains)
	}
	for _, args := range [][]string{
		append([]string{"dns", VXLANInterface}, servers...),
		append([]string{"domain", VXLANInterface}, domains...),
		{"default-route", VXLANInterface, map[bool]string{true: "yes", false: "no"}[d.Primary]},
	} {
		if out, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("resolvectl %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func routingDomains(ds []string) []string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = "~" + d
	}
	return out
}

// resolvConf replaces /etc/resolv.conf after backing it up. Only a full-tunnel resolver fits there: it cannot route by domain.
func (s *session) resolvConf(d plan.DNS) error {
	if !d.Primary {
		return nil
	}
	path := s.b.ResolvConf
	if path == "" {
		path = "/etc/resolv.conf"
	}
	backup := filepath.Join(s.b.StateDir, "resolv.conf.backup")
	orig, err := os.ReadFile(path)
	existed := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	args := map[string]string{"path": path, "backup": backup, "existed": strconv.FormatBool(existed)}
	if err := s.record(opResolvConf, args); err != nil {
		return err
	}
	if existed {
		if err := atomicfile.Write(backup, orig, 0o600); err != nil {
			return err
		}
	}
	return atomicfile.Write(realPath(path), []byte(resolvConfText(d.Servers, d.Search)), 0o644)
}

func resolvConfText(servers []netip.Addr, search []string) string {
	var b strings.Builder
	b.WriteString("# Managed by lanroam while connected; restored on down.\n")
	for _, s := range servers {
		b.WriteString("nameserver " + s.String() + "\n")
	}
	if len(search) > 0 {
		b.WriteString("search " + strings.Join(search, " ") + "\n")
	}
	return b.String()
}
