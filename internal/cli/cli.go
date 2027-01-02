// Package cli is the lanroam command line, a thin client of the lanroamd socket API.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/private"
	"github.com/applied-chaos/lanroam/internal/version"
)

// Env is what the CLI learns from the machine it runs on.
type Env struct {
	Socket   string
	Hostname string
	OS       string
	Stdin    io.Reader                                                                     // read by `login --token -`
	Token    string                                                                        // LANROAM_TOKEN
	Update   func(ctx context.Context, w io.Writer, prerelease bool, version string) error // nil where self-update is unavailable
	OpenURL  func(url string) error                                                        // nil where there is no browser to open as the user
}

const usage = `usage: lanroam <command>

  login [--name NAME] [--token TOKEN|-]
                         sign in with a device code, or an enrolment token.
                         A device code sign-in shows who approved it and asks before
                         adding the network (default no; script: echo y | lanroam login).
                         Prefer LANROAM_TOKEN or "--token -" (stdin): a TOKEN
                         on the command line shows in ps and shell history.
  login NETWORK          sign in again to a network your organisation asks you to,
                         without adding it again
  networks [--json]      list this machine's devices
  status [--json]        daemon and network state
  up [NETWORK]           connect a network (one at a time)
  down                   disconnect
  set mode NETWORK full|subnet [--routes CIDR,...] [--local-ipv6 block|allow]
           [--block-reconnecting on|off]
                         send all traffic (full) or only the LAN (subnet)
  set local-ipv6 NETWORK block|allow
                         block or allow local IPv6 in full mode when the home LAN has none
  set block-reconnecting NETWORK on|off
                         in full mode, block traffic while a lost connection reconnects
  logout NETWORK         forget and revoke the device for a network
  diag [-o FILE]         write a redacted support bundle
  update [--rc | --version VERSION]
                         install the latest stable release (--rc: newest release candidate; --version: exactly this one, even if older)
  version
`

// errUsage means the command line made no sense, so nothing was done.
var errUsage = errors.New("unexpected arguments")

func isHelp(arg string) bool { return arg == "--help" || arg == "-help" || arg == "-h" }

// Run executes one command and returns the process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, env Env) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if args[0] == "help" || slices.ContainsFunc(args, isHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	}
	c := ipc.Dial(env.Socket)
	var err error
	switch args[0] {
	case "login":
		err = login(ctx, c, args[1:], stdout, env)
	case "networks":
		err = networks(ctx, c, args[1:], stdout)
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
	case "up":
		if len(args) > 2 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		var n ipc.NetworkInfo
		if n, err = c.Up(ctx, argAt(args, 1)); err == nil {
			if n.LANIPv4 != "" {
				fmt.Fprintf(stdout, "Connected to %s (%s, %s mode)\n", clean(n.Network), clean(n.LANIPv4), clean(n.Mode))
			} else {
				fmt.Fprintf(stdout, "Connected to %s (%s mode)\n", clean(n.Network), clean(n.Mode))
			}
			if n.RefusedDomain != "" {
				fmt.Fprintf(stdout, "Warning: %s\n", refusedDomainWarning(n))
			}
			if n.LocalDNS {
				fmt.Fprintf(stdout, "Warning: %s\n", localDNSWarning)
			}
			if n.DNSContested {
				fmt.Fprintf(stdout, "Warning: %s\n", contestedDNSWarning)
			}
			if u := n.UpdateRequired; u != nil {
				fmt.Fprintf(stdout, "Warning: %s %s\n", requiredUpdateWarning(u), ipc.HowToUpdate)
			}
			if signInDueSoon(n) {
				fmt.Fprintf(stdout, "Warning: %s\n", signInWarning(n))
			}
		}
	case "down":
		if len(args) != 1 {
			err = errUsage
		} else if err = c.Down(ctx); err == nil {
			fmt.Fprintln(stdout, "Disconnected")
		}
	case "set":
		if len(args) < 4 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		switch args[1] {
		case "mode":
			err = setMode(ctx, c, args[2:], stdout)
		case "local-ipv6":
			if len(args) != 4 {
				fmt.Fprint(stderr, usage)
				return 2
			}
			var n ipc.NetworkInfo
			if n, err = c.SetLocalIPv6(ctx, args[2], plan.LocalIPv6(args[3])); err == nil {
				fmt.Fprintf(stdout, "%s local IPv6 is set to %s\n", clean(n.Network), clean(n.LocalIPv6))
			}
		case "block-reconnecting":
			if len(args) != 4 {
				fmt.Fprint(stderr, usage)
				return 2
			}
			var on bool
			if on, err = onOff(args[3]); err != nil {
				break
			}
			var n ipc.NetworkInfo
			if n, err = c.SetBlockReconnecting(ctx, args[2], on); err == nil {
				note := ""
				if n.Mode == plan.Subnet {
					note = ", but only applies in full mode"
				}
				fmt.Fprintf(stdout, "%s blocking while reconnecting is %s%s\n", clean(n.Network), onOffText(n.BlockReconnecting), note)
			}
		default:
			fmt.Fprint(stderr, usage)
			return 2
		}
	case "diag":
		err = diag(ctx, c, args[1:], stdout)
	case "update":
		rc := len(args) == 2 && args[1] == "--rc"
		pinned := ""
		if len(args) == 3 && args[1] == "--version" {
			pinned = args[2]
		}
		switch {
		case env.Update == nil:
			err = errors.New("update is not available here")
		case len(args) > 1 && !rc && pinned == "":
			err = errors.New("usage: lanroam update [--rc | --version VERSION]")
		default:
			err = env.Update(ctx, stdout, rc, pinned)
		}
	case "version":
		if len(args) != 1 {
			err = errUsage
		} else {
			fmt.Fprintln(stdout, "lanroam", version.String())
		}
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if errors.Is(err, errUsage) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "lanroam:", clean(err.Error()))
		return 1
	}
	return 0
}

func argAt(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}

// flags returns the flags of a command, and a parser that refuses anything else among args.
func flags(name string, args []string) (*flag.FlagSet, func() error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs, func() error {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return errUsage
		}
		return nil
	}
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
	if err := private.WriteFile(*path, b); err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote %s\n", *path)
	return nil
}
