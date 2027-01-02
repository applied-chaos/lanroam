package cli

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
)

func set(ctx context.Context, c *ipc.Client, args []string, out io.Writer) error {
	if len(args) < 3 {
		return errUsage
	}
	switch setting, rest := args[0], args[1:]; {
	case setting == "mode":
		return setMode(ctx, c, rest, out)
	case setting == "local-ipv6" && len(rest) == 2:
		return setLocalIPv6(ctx, c, rest[0], rest[1], out)
	case setting == "block-reconnecting" && len(rest) == 2:
		return setBlockReconnecting(ctx, c, rest[0], rest[1], out)
	}
	return errUsage
}

func setLocalIPv6(ctx context.Context, c *ipc.Client, network, value string, out io.Writer) error {
	n, err := c.SetLocalIPv6(ctx, network, plan.LocalIPv6(value))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s local IPv6 is set to %s\n", clean(n.Network), clean(n.LocalIPv6))
	return nil
}

func setBlockReconnecting(ctx context.Context, c *ipc.Client, network, value string, out io.Writer) error {
	on, err := onOff(value)
	if err != nil {
		return err
	}
	n, err := c.SetBlockReconnecting(ctx, network, on)
	if err != nil {
		return err
	}
	note := ""
	if n.Mode == plan.Subnet {
		note = ", but only applies in full mode"
	}
	fmt.Fprintf(out, "%s blocking while reconnecting is %s%s\n", clean(n.Network), onOffText(n.BlockReconnecting), note)
	return nil
}

func onOff(v string) (bool, error) {
	switch v {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, fmt.Errorf(`blocking while reconnecting must be "on" or "off", not %q`, v)
}

func onOffText(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func setMode(ctx context.Context, c *ipc.Client, args []string, out io.Writer) error {
	fs, parse := flags("set mode", args[2:])
	routes := fs.String("routes", "", "extra IPv4 or IPv6 CIDRs through the network, comma separated (subnet mode)")
	localIPv6 := fs.String("local-ipv6", "", "local IPv6 in full mode when the home LAN has none: block or allow")
	blockFlag := fs.String("block-reconnecting", "", "in full mode, block traffic while reconnecting: on or off")
	if err := parse(); err != nil {
		return err
	}
	var block *bool
	if *blockFlag != "" {
		on, err := onOff(*blockFlag)
		if err != nil {
			return err
		}
		block = &on
	}
	var rs []string
	if *routes != "" {
		for _, r := range strings.Split(*routes, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(r))
			if err != nil {
				return fmt.Errorf("--routes: %q is not an IPv4 or IPv6 CIDR", r)
			}
			rs = append(rs, p.String())
		}
	}
	n, err := c.SetRouting(ctx, args[0], ipc.ModeRequest{Mode: plan.Mode(args[1]), Routes: rs, LocalIPv6: plan.LocalIPv6(*localIPv6), BlockReconnecting: block})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s is in %s mode", clean(n.Network), clean(n.Mode))
	if len(n.Routes) > 0 {
		ss := make([]string, len(n.Routes))
		for i, r := range n.Routes {
			ss[i] = r.String()
		}
		fmt.Fprintf(out, " (%s)", strings.Join(ss, ", "))
	}
	if *localIPv6 != "" && n.LocalIPv6 != "" {
		fmt.Fprintf(out, " (local IPv6: %s)", clean(n.LocalIPv6))
	}
	if block != nil {
		fmt.Fprintf(out, " (blocking while reconnecting: %s)", onOffText(n.BlockReconnecting))
	}
	fmt.Fprintln(out)
	return nil
}
