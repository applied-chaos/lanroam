package macos

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/applied-chaos/lanroam/internal/journal"
)

// opKind is a journal op kind; each has the Args that undo it.
type opKind string

const (
	opFeth   opKind = "feth"   // name
	opRoute  opKind = "route"  // dest, and gateway or interface
	opShadow opKind = "shadow" // a removed route to restore
	opRoute6 opKind = "route6" // dest, gateway
	opBlock6 opKind = "block6" // dest
	opDNS    opKind = "dns"    // key
	opDHCP   opKind = "dhcp"   // interface
)

// undoOp is a journal op parsed and validated, ready to turn into a command.
type undoOp struct {
	kind  opKind
	name  string       // feth, dhcp interface or dns key
	dest  netip.Prefix // route
	dest6 string       // route6
	gw6   string       // route6 gateway, an address that may carry a zone
	hop   hop          // route, route6 gateway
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
	case opRoute, opShadow:
		if u.dest, err = netip.ParsePrefix(a["dest"]); err != nil {
			return u, fmt.Errorf("journal %s dest %q: %w", u.kind, a["dest"], err)
		}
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
		if _, err = netip.ParsePrefix(a["dest"]); err != nil {
			return u, fmt.Errorf("journal block6 dest %q: %w", a["dest"], err)
		}
		u.dest6 = a["dest"]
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
		return command{name: cmdRoute, args: append([]string{"-n", "add", "-net", u.dest.String()}, u.hop.args()...)}
	case opRoute6:
		return command{name: cmdRoute, args: []string{"-n", "delete", "-inet6", u.dest6, u.gw6}}
	case opBlock6:
		return command{name: cmdRoute, args: []string{"-n", "delete", "-inet6", u.dest6, "::1"}}
	case opDNS:
		return command{name: cmdScutil, stdin: "remove " + u.name + "\n"}
	case opDHCP:
		return command{name: cmdIpconfig, args: []string{"set", u.name, "NONE"}}
	}
	panic("unreachable: decodeOp rejects unknown kinds")
}

// goneText is what each kind's tool prints when the thing an undo removes no longer exists.
// route prints "bad address" when the interface or zone it names has been destroyed.
var goneText = map[opKind][]string{
	opFeth: {"does not exist"}, opDHCP: {"does not exist"}, opDNS: {"No such key"},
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
	c := u.command()
	out, err := b.Runner.Run(ctx, c.stdin, c.name, c.args...)
	if err != nil && !slices.ContainsFunc(goneText[u.kind], func(g string) bool { return strings.Contains(out, g) }) {
		return err
	}
	return nil
}
