package macos

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/journal"
)

type opKind string

const (
	opFeth    opKind = "feth"
	opRoute   opKind = "route"
	opShadow  opKind = "shadow"
	opRoute6  opKind = "route6"
	opBlock6  opKind = "block6"
	opDNS     opKind = "dns"
	opDHCP    opKind = "dhcp"
	opPF      opKind = "pf" // token of a reference that keeps pf enabled
	opFilter  opKind = "filter"
	opPrimary opKind = "primary"
)

type undoOp struct {
	kind  opKind
	name  string
	dest  netip.Prefix
	host  bool
	dhcp  string // the interface whose DHCP lease brought the route
	dest6 string
	gw6   string
	hop   hop
}

func decodeOp(op journal.Op) (undoOp, error) {
	a := op.Args
	u := undoOp{kind: opKind(op.Kind)}
	var err error
	switch u.kind {
	case opFeth:
		u.name, err = need(a, "name")
	case opDNS:
		u.name, err = need(a, "key")
	case opDHCP:
		u.name, err = need(a, "interface")
	case opPF:
		u.name, err = need(a, "token")
	case opFilter, opPrimary:
	case opRoute, opShadow:
		if u.dest, err = netip.ParsePrefix(a["dest"]); err != nil {
			return u, fmt.Errorf("journal %s dest %q: %w", u.kind, a["dest"], err)
		}
		u.host, u.dhcp, u.hop.scope = a["type"] == "host", a["dhcp"], a["scope"]
		if gw := a["gateway"]; gw != "" {
			u.hop.gateway, err = netip.ParseAddr(gw)
		} else {
			u.hop.iface, err = need(a, "interface")
		}
	case opRoute6:
		if _, err = netip.ParsePrefix(a["dest"]); err != nil {
			return u, fmt.Errorf("journal route6 dest %q: %w", a["dest"], err)
		}
		u.dest6 = a["dest"]
		u.gw6, err = need(a, "gateway")
	case opBlock6:
		p, perr := netip.ParsePrefix(a["dest"])
		if perr != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			return u, fmt.Errorf("journal block6 dest %q: must be an IPv6 prefix", a["dest"])
		}
		u.dest = p
	default:
		err = fmt.Errorf("unknown journal op %q", op.Kind)
	}
	return u, err
}

func need(a map[string]string, k string) (string, error) {
	if a[k] == "" {
		return "", fmt.Errorf("journal op lacks %q", k)
	}
	return a[k], nil
}

func (u undoOp) command() command {
	switch u.kind {
	case opFeth:
		return command{name: cmdIfconfig, args: []string{u.name, "destroy"}}
	case opRoute:
		return command{name: cmdRoute, args: append([]string{"-n", "delete", "-net", u.dest.String()}, u.hop.args()...)}
	case opShadow:
		args := slices.Concat([]string{"-n", "add"}, target(u.dest, u.host), u.hop.args())
		if u.dest.IsSingleIP() && !u.host && u.hop.iface != "" {
			args = append(args, "-cloning") // without it, macOS makes the Mac itself the next hop
		}
		return command{name: cmdRoute, args: args}
	case opRoute6:
		return command{name: cmdRoute, args: []string{"-n", "delete", "-inet6", u.dest6, u.gw6}}
	case opBlock6:
		return command{name: cmdRoute, args: []string{"-n", "delete", "-inet6", u.dest.String(), "::1"}}
	case opDNS:
		return command{name: cmdScutil, stdin: "remove " + u.name + "\n"}
	case opPrimary:
		return command{name: cmdScutil, stdin: removePrimary}
	case opPF:
		return command{name: cmdPfctl, args: []string{"-X", u.name}}
	case opDHCP:
		return command{name: cmdIpconfig, args: []string{"set", u.name, "NONE"}}
	default:
		panic("unreachable: Undo handles the rest")
	}
}

// route prints "bad address" when the interface or zone it names has been destroyed.
var alreadyUndoneOutput = map[opKind][]string{
	opFeth: {"does not exist"}, opDHCP: {"does not exist", "doesn't exist"}, opDNS: {"No such key"}, opPF: {"token invalid", "pf not enabled"},
	opRoute: {"not in table", "bad address"}, opRoute6: {"not in table", "bad address"},
	opBlock6: {"not in table", "bad address"},
	opShadow: {"File exists", "bad address", "Network is unreachable"},
}

// Undo reverses one journalled change. Changes that are already gone are not errors, so replay can be retried.
func (b *Backend) Undo(ctx context.Context, op journal.Op) error {
	u, err := decodeOp(op)
	if err != nil {
		return err
	}
	if u.kind == opFilter {
		return b.flushSessionRules(ctx)
	}
	if u.dhcp != "" && !b.leaseOffers(ctx, u.dhcp, u.dest) {
		return nil
	}
	c := u.command()
	out, err := b.run(ctx, c)
	if err != nil && !slices.ContainsFunc(alreadyUndoneOutput[u.kind], func(g string) bool { return strings.Contains(out, g) }) {
		return err
	}
	return nil
}
