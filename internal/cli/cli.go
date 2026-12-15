// Package cli is the lanroam command line, a thin client of the lanroamd socket API.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/version"
)

// Env is what the CLI learns from the machine it runs on.
type Env struct {
	Socket   string
	Hostname string
	OS       string
}

const usage = `usage: lanroam <command>

  login [--name NAME]    sign in with a device code
  networks [--json]      list this machine's Devices
  up [NETWORK]           connect, disconnecting any other Network
  down                   disconnect and restore routes and DNS
  set mode full|subnet [--routes CIDR,...] [--network NETWORK]
                         all traffic through the Network, or only its LAN and the routes
  status [--json]        daemon and Network state
  logout NETWORK         forget and revoke the Device for a Network
  diag [-o FILE]         write a redacted support bundle
  version
`

// Run executes one command and returns the process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, env Env) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	c := ipc.Dial(env.Socket)
	var err error
	switch args[0] {
	case "login":
		err = login(ctx, c, args[1:], stdout, env)
	case "networks":
		err = networks(ctx, c, args[1:], stdout)
	case "up":
		err = up(ctx, c, args[1:], stdout)
	case "down":
		if err = c.Down(ctx); err == nil {
			fmt.Fprintln(stdout, "Disconnected")
		}
	case "set":
		if len(args) < 3 || args[1] != "mode" {
			fmt.Fprint(stderr, usage)
			return 2
		}
		err = setMode(ctx, c, args[2], args[3:], stdout)
	case "status":
		err = status(ctx, c, args[1:], stdout)
	case "logout":
		if len(args) != 2 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		if err = c.Logout(ctx, args[1]); err == nil {
			fmt.Fprintf(stdout, "Logged out of %s\n", args[1])
		}
	case "diag":
		err = diag(ctx, c, args[1:], stdout)
	case "version":
		fmt.Fprintln(stdout, "lanroam", version.String())
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "lanroam:", err)
		return 1
	}
	return 0
}

func flags(name string, args []string) (*flag.FlagSet, func() error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs, func() error { return fs.Parse(args) }
}

func login(ctx context.Context, c *ipc.Client, args []string, out io.Writer, env Env) error {
	fs, parse := flags("login", args)
	name := fs.String("name", env.Hostname, "Device name")
	if err := parse(); err != nil {
		return err
	}
	st, err := c.LoginStart(ctx, ipc.LoginRequest{Name: *name, OS: env.OS})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Open %s\nand enter the code %s (expires in %s)\nWaiting for approval...\n",
		st.VerificationURIComplete, st.UserCode, (time.Duration(st.ExpiresIn) * time.Second).String())
	n, err := c.LoginWait(ctx, st.LoginID)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Logged in to %s (%s)\n", n.Network, n.Address)
	return nil
}

func printJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func networks(ctx context.Context, c *ipc.Client, args []string, out io.Writer) error {
	fs, parse := flags("networks", args)
	asJSON := fs.Bool("json", false, "JSON output")
	if err := parse(); err != nil {
		return err
	}
	ns, err := c.Networks(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		if ns == nil {
			ns = []ipc.NetworkInfo{}
		}
		return printJSON(out, ns)
	}
	return table(out, ns)
}

func table(out io.Writer, ns []ipc.NetworkInfo) error {
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NETWORK\tADDRESS\tMODE\tSTATE")
	for _, n := range ns {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", n.Network, n.Address, n.Mode, strings.ReplaceAll(n.State, "_", " "))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, n := range ns {
		updateNotice(out, n)
	}
	return nil
}

func updateNotice(out io.Writer, n ipc.NetworkInfo) {
	switch {
	case n.UpdateRequired:
		fmt.Fprintf(out, "%s: update required (minimum %s); run `lanroam update`\n", n.Network, n.MinClientVersion)
	case n.UpdateAvailable:
		fmt.Fprintf(out, "%s: update available: %s; run `lanroam update`\n", n.Network, n.RecommendedClientVersion)
	}
}

// pick returns the named Network, or the only one if none is named.
func pick(ctx context.Context, c *ipc.Client, name string) (string, error) {
	if name != "" {
		return name, nil
	}
	ns, err := c.Networks(ctx)
	if err != nil {
		return "", err
	}
	switch len(ns) {
	case 0:
		return "", errors.New("no networks; run `lanroam login`")
	case 1:
		return ns[0].NetworkID, nil
	}
	names := make([]string, len(ns))
	for i, n := range ns {
		names[i] = n.Network
	}
	return "", fmt.Errorf("several networks (%s); name one", strings.Join(names, ", "))
}

func up(ctx context.Context, c *ipc.Client, args []string, out io.Writer) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	ref, err := pick(ctx, c, name)
	if err != nil {
		return err
	}
	n, err := c.Up(ctx, ref)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Connected to %s (%s)\n", n.Network, n.Lease)
	updateNotice(out, n)
	return nil
}

func setMode(ctx context.Context, c *ipc.Client, mode string, args []string, out io.Writer) error {
	fs, parse := flags("set mode", args)
	routes := fs.String("routes", "", "extra CIDRs through the Network, comma separated (subnet mode)")
	network := fs.String("network", "", "Network name or ID")
	if err := parse(); err != nil {
		return err
	}
	ref, err := pick(ctx, c, *network)
	if err != nil {
		return err
	}
	var rs []string
	if *routes != "" {
		rs = strings.Split(*routes, ",")
	}
	n, err := c.SetMode(ctx, ref, mode, rs)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s: %s mode", n.Network, n.Mode)
	if len(n.Routes) > 0 {
		fmt.Fprintf(out, " (%s)", strings.Join(n.Routes, ", "))
	}
	fmt.Fprintln(out)
	return nil
}

func status(ctx context.Context, c *ipc.Client, args []string, out io.Writer) error {
	fs, parse := flags("status", args)
	asJSON := fs.Bool("json", false, "JSON output")
	if err := parse(); err != nil {
		return err
	}
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		if st.Networks == nil {
			st.Networks = []ipc.NetworkInfo{}
		}
		return printJSON(out, st)
	}
	fmt.Fprintf(out, "lanroamd %s\n", st.Version)
	return table(out, st.Networks)
}

func diag(ctx context.Context, c *ipc.Client, args []string, out io.Writer) error {
	fs, parse := flags("diag", args)
	path := fs.String("o", "lanroam-diag-"+time.Now().UTC().Format("20060102T150405Z")+".json", "output file")
	if err := parse(); err != nil {
		return err
	}
	b, err := c.Diag(ctx)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*path, b, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote %s\n", *path)
	return nil
}
