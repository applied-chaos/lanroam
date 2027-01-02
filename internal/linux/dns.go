//go:build linux

package linux

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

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

const defaultResolvConf = "/etc/resolv.conf"

// sessionDNS is what a session set, and in Full mode what it takes to notice when other software changes it.
type sessionDNS struct {
	applied   *plan.DNS // the last settings that were put in place whole
	want      *plan.DNS // nil until the home LAN gives a DNS server
	inFile    bool      // resolv.conf is ours
	fileFixes plan.Repairs
	links     map[string]*silencedLink
	contested bool // other software keeps changing the settings
}

func (b *Backend) dnsMode() DNSMode {
	if b.DNS != DNSAuto {
		return b.DNS
	}
	if resolvedRunning() {
		return DNSResolved
	}
	return DNSResolvConf
}

func resolvedRunning() bool {
	if _, err := os.Stat("/run/systemd/resolve/io.systemd.Resolve"); err != nil {
		return false
	}
	_, err := exec.LookPath("resolvectl")
	return err == nil
}

func (b *Backend) resolvConfPath() string { return cmp.Or(b.ResolvConf, defaultResolvConf) }

func (s *session) applyDNS(ctx context.Context, d plan.DNS) error {
	if s.b.dnsMode() == DNSResolved {
		if err := resolvectl(ctx, d); err != nil {
			return err
		}
	}
	if d.Primary {
		s.dns.want = &d
		if err := s.keepDNS(ctx); err != nil {
			return err
		}
	}
	s.dns.applied = &d
	return nil
}

// keepDNS puts the home DNS settings back when other software changes them. The filter blocks lookups until then.
func (s *session) keepDNS(ctx context.Context) error {
	if s.dns.want == nil {
		return nil
	}
	resolved := s.b.dnsMode() == DNSResolved
	contested := false
	var errs []error
	if resolved {
		c, err := s.silenceLinks(ctx)
		contested, errs = c, append(errs, err)
	}
	if !resolved || s.dns.inFile || bypassesResolved(s.b.resolvConfPath()) {
		c, err := s.keepResolvConf(*s.dns.want)
		contested, errs = contested || c, append(errs, err)
	}
	if contested && !s.dns.contested {
		slog.Warn("another program keeps changing the DNS settings; its lookups stay blocked")
	}
	s.dns.contested = contested
	return errors.Join(errs...)
}

// followDNS takes up a DNS server or home domain that the LAN first offers, or changes, after connect.
func (s *session) followDNS(ctx context.Context, l dhcp.Lease) {
	d := plan.DNSFor(s.spec.Mode, toPlanLease(l))
	if d == nil || s.dns.applied != nil && reflect.DeepEqual(d, s.dns.applied) {
		return
	}
	if err := s.applyDNS(ctx, *d); err != nil {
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
		if _, err := runResolvectl(ctx, args...); err != nil {
			return err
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

// bypassesResolved reports a resolv.conf that sends programs past systemd-resolved to servers of its own.
func bypassesResolved(path string) bool {
	return filepath.Dir(realPath(path)) != filepath.Dir(resolvedUplinks) && len(nameserversIn(path)) > 0
}

// keepResolvConf writes /etc/resolv.conf, first saving what other software last put there. It leaves the file contested
// when that software has changed it too often lately.
func (s *session) keepResolvConf(d plan.DNS) (contested bool, err error) {
	path, backup := s.b.resolvConfPath(), filepath.Join(s.b.StateDir, "resolv.conf.backup")
	want := resolvConfText(d.Servers, d.Search)
	found, err := os.ReadFile(path)
	existed := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if string(found) == want {
		return false, nil
	}
	if !s.dns.fileFixes.Allow(time.Now()) {
		return true, nil
	}
	if !s.dns.inFile {
		if err := s.record(opResolvConf, map[string]string{"path": path, "backup": backup, "existed": strconv.FormatBool(existed)}); err != nil {
			return false, err
		}
		if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		s.dns.inFile = true
	}
	if existed && !isOurResolvConf(found) {
		if err := atomicfile.Write(backup, found, 0o600); err != nil {
			return false, err
		}
	}
	return false, atomicfile.Write(realPath(path), []byte(want), 0o644)
}

const resolvConfMark = "# Managed by lanroam while connected; restored on down.\n"

func isOurResolvConf(b []byte) bool { return bytes.HasPrefix(b, []byte(resolvConfMark)) }

func resolvConfText(servers []netip.Addr, search []string) string {
	var b strings.Builder
	b.WriteString(resolvConfMark)
	for _, s := range servers {
		b.WriteString("nameserver " + s.String() + "\n")
	}
	if len(search) > 0 {
		b.WriteString("search " + strings.Join(search, " ") + "\n")
	}
	return b.String()
}
