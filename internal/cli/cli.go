// Package cli is the lanroam command line, a thin client of the lanroamd socket API.
package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/private"
	"github.com/applied-chaos/lanroam/internal/safetext"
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

// declineTimeout only limits the wait: lanroamd finishes a decline it has been sent.
var declineTimeout = 10 * time.Second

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

func login(ctx context.Context, c *ipc.Client, args []string, out io.Writer, env Env) error {
	fs, _ := flags("login", args)
	name := fs.String("name", env.Hostname, "device name")
	token := fs.String("token", "", "enrolment token (headless; no browser)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case fs.NArg() == 1 && fs.NFlag() == 0:
		return signInAgain(ctx, c, fs.Arg(0), out, env)
	case fs.NArg() > 0:
		return errors.New("usage: lanroam login NETWORK, or lanroam login [--name NAME] [--token TOKEN|-]")
	}
	if *token == "-" {
		if env.Stdin == nil {
			return errors.New("no stdin to read the token from")
		}
		b, err := io.ReadAll(io.LimitReader(env.Stdin, 4096))
		if err != nil {
			return err
		}
		*token = strings.TrimSpace(string(b))
		if *token == "" {
			return errors.New("empty token on stdin")
		}
	}
	if *token == "" {
		*token = env.Token
	}
	if *token != "" {
		n, err := c.LoginToken(ctx, ipc.TokenLogin{Token: *token, Name: *name, OS: env.OS})
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Logged in to %s\n", clean(n.Network))
		return nil
	}
	st, err := c.LoginStart(ctx, ipc.LoginRequest{Name: *name, OS: env.OS})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Open %s\nand enter the code %s (expires in %s)\nWaiting for approval...\n",
		clean(st.VerificationURIComplete), clean(st.UserCode), (time.Duration(st.ExpiresIn) * time.Second).String())
	pv, err := c.LoginWait(ctx, st.LoginID)
	if err != nil {
		return err
	}
	n, err := confirmLogin(ctx, c, pv, out, env.Stdin)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Logged in to %s\n", clean(n.Network))
	return nil
}

// confirmLogin shows who approved the sign-in and stores the Network only on a yes; no answer declines.
func confirmLogin(ctx context.Context, c *ipc.Client, pv ipc.SignInPreview, out io.Writer, in io.Reader) (ipc.NetworkInfo, error) {
	if email := strings.TrimSpace(clean(pv.ApproverEmail)); email != "" {
		fmt.Fprintf(out, "Approved by %s\n", email)
	} else {
		fmt.Fprintln(out, "The server did not name the approver.")
	}
	fmt.Fprintf(out, "Join %s, owned by %s? [y/N] ", clean(pv.Network), clean(pv.Account))
	answer := make(chan string, 1)
	go func() {
		var line string
		if in != nil {
			line, _ = bufio.NewReader(io.LimitReader(in, 64)).ReadString('\n')
		}
		answer <- strings.ToLower(strings.TrimSpace(line))
	}()
	var yes bool
	select {
	case a := <-answer:
		yes = a == "y" || a == "yes"
	case <-ctx.Done():
	}
	fmt.Fprintln(out)
	if yes {
		return c.LoginConfirm(ctx, pv.ConfirmID)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), declineTimeout)
	defer cancel()
	if err := c.LoginDecline(ctx, pv.ConfirmID); err != nil {
		return ipc.NetworkInfo{}, err
	}
	return ipc.NetworkInfo{}, errors.New("sign-in not confirmed, nothing was added; to confirm in a script run 'echo y | lanroam login', or use --token")
}

func printJSON(out io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(safetext.EscapeJSON(b)))
	return err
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

// accountKey tells Accounts apart, since two can share a name.
func accountKey(n ipc.NetworkInfo) string { return cmp.Or(n.AccountID, n.Account) }

func table(out io.Writer, ns []ipc.NetworkInfo) error {
	byAccount := false
	for _, n := range ns {
		byAccount = byAccount || accountKey(n) != accountKey(ns[0])
	}
	if byAccount {
		ns = slices.Clone(ns)
		slices.SortStableFunc(ns, func(a, b ipc.NetworkInfo) int {
			return cmp.Or(strings.Compare(a.Account, b.Account), strings.Compare(accountKey(a), accountKey(b)), strings.Compare(a.Network, b.Network))
		})
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	if byAccount {
		fmt.Fprint(tw, "ACCOUNT\t")
	}
	fmt.Fprintln(tw, "NETWORK\tLAN ADDRESS\tSTATE\tMODE\tLOCAL IPV6\tBLOCKING")
	for i, n := range ns {
		if byAccount {
			acct := clean(n.Account)
			switch {
			case acct == "":
				acct = "-"
			case i > 0 && accountKey(ns[i-1]) == accountKey(n):
				acct = ""
			}
			fmt.Fprintf(tw, "%s\t", acct)
		}
		s := "disconnected"
		switch {
		case n.Revoked:
			s = "signed out"
		case n.Disabled:
			s = "disabled"
		case n.Suspended:
			s = "suspended"
		case n.UpdateRequired != nil && n.UpdateRequired.Blocked:
			s = "update required"
		case n.SignIn != nil && n.SignIn.Blocked:
			s = "sign-in required"
		case n.ConnectPhase != "":
			s = "connecting: " + clean(n.ConnectPhase)
		case n.Reconnecting:
			s = "reconnecting"
		case n.Connected:
			s = "connected"
		case n.Degraded:
			s = "disconnected (cleanup pending)"
		}
		addr := clean(n.LANIPv4)
		if addr == "" {
			addr = "-"
		}
		v6 := "-"
		if n.Mode == plan.Full && n.LocalIPv6 != "" {
			v6 = clean(n.LocalIPv6)
		}
		blocking := "-"
		if n.Mode == plan.Full {
			blocking = onOffText(n.BlockReconnecting)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", clean(n.Network), addr, s, clean(n.Mode), v6, blocking)
	}
	return tw.Flush()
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
	fmt.Fprintf(out, "lanroamd %s\n", clean(st.Version))
	switch {
	case st.UpdateRequired:
		fmt.Fprintf(out, "Update required: Admin needs %s or newer\n", clean(st.MinVersion))
	case st.UpdateAvailable:
		fmt.Fprintf(out, "Update available: %s\n", clean(st.RecommendedVersion))
	}
	if err := table(out, st.Networks); err != nil {
		return err
	}
	for _, n := range st.Networks {
		details(out, n)
	}
	return nil
}

const (
	localDNSWarning         = "No home DNS server: lookups use the local network's DNS."
	contestedDNSWarning     = "Another program keeps changing the DNS settings: names may not resolve."
	localLANBlocked         = "Off while connected: printers and other devices on the network you are visiting cannot be reached."
	blockedWarning          = "Traffic is blocked: run lanroam down to go online without LANRoam."
	blockedForUpdateWarning = "Traffic is blocked: run lanroam down before downloading the update."
	blockedForSignInWarning = "Traffic is blocked: run lanroam down before signing in on this computer."
)

func managedNames(ms []plan.ManagedSetting) string {
	var names []string
	for _, m := range ms {
		switch m {
		case plan.ManagedRouteMode:
			names = append(names, "route mode")
		case plan.ManagedLocalIPv6:
			names = append(names, "local IPv6")
		case plan.ManagedBlockReconnecting:
			names = append(names, "blocking while reconnecting")
		case plan.ManagedLocalLANAccess:
			names = append(names, "local LAN access")
		}
	}
	return strings.Join(names, ", ")
}

func refusedDomainWarning(n ipc.NetworkInfo) string {
	return fmt.Sprintf("Home names may not resolve: the home network uses the public domain %q. Change it on the home router.", clean(n.RefusedDomain))
}

func requiredUpdateWarning(u *version.Requirement) string {
	need := clean(version.Bare(u.MinimumVersion))
	if u.Blocked {
		return fmt.Sprintf("Not connected until you update to LANRoam %s or newer.", need)
	}
	return fmt.Sprintf("Update required: LANRoam %s or newer by %s.", need, u.Deadline.Local().Format("2 Jan 2006 15:04"))
}

func details(out io.Writer, n ipc.NetworkInfo) {
	managed := managedNames(n.ManagedSettings)
	if n.LANIPv4 == "" && n.LANIPv6 == "" && len(n.ActiveRoutes) == 0 && n.LastError == "" && !n.TrafficBlocked && n.UpdateRequired == nil && managed == "" && !n.LocalLANBlocked && !signInDueSoon(n) {
		return
	}
	fmt.Fprintf(out, "\n%s\n", clean(n.Network))
	blocked := n.UpdateRequired != nil && n.UpdateRequired.Blocked
	if managed != "" {
		fmt.Fprintf(out, "  Managed by your organisation: %s\n", managed)
	}
	if n.LocalLANBlocked {
		fmt.Fprintf(out, "  Local LAN    %s\n", localLANBlocked)
	}
	if u := n.UpdateRequired; u != nil {
		fmt.Fprintf(out, "  Warning      %s\n               %s\n", requiredUpdateWarning(u), ipc.HowToUpdate)
	}
	if signInDueSoon(n) {
		fmt.Fprintf(out, "  Warning      %s\n", signInWarning(n))
	}
	if n.LastError != "" && !blocked {
		fmt.Fprintf(out, "  Error        %s\n", clean(n.LastError))
		if t, err := time.Parse(time.RFC3339, n.NextAttempt); err == nil {
			fmt.Fprintf(out, "  Retry at     %s\n", t.Local().Format(time.TimeOnly))
		}
	}
	if n.TrafficBlocked {
		warning := blockedWarning
		switch {
		case blocked:
			warning = blockedForUpdateWarning
		case n.SignIn != nil && n.SignIn.Blocked:
			warning = blockedForSignInWarning
		}
		fmt.Fprintf(out, "  Warning      %s\n", warning)
	}
	if n.LocalDNS {
		fmt.Fprintf(out, "  Warning      %s\n", localDNSWarning)
	}
	if n.RefusedDomain != "" {
		fmt.Fprintf(out, "  Warning      %s\n", refusedDomainWarning(n))
	}
	if n.DNSContested {
		fmt.Fprintf(out, "  Warning      %s\n", contestedDNSWarning)
	}
	if n.LANIPv4 != "" {
		fmt.Fprintf(out, "  LAN IPv4     %s\n", clean(n.LANIPv4))
	}
	if n.LANIPv6 != "" {
		fmt.Fprintf(out, "  LAN IPv6     %s\n", clean(n.LANIPv6))
	}
	if n.MACAddress != "" {
		fmt.Fprintf(out, "  MAC address  %s\n", clean(n.MACAddress))
	}
	for i, r := range n.ActiveRoutes {
		label, hop := "               ", "dev "+r.Via
		if i == 0 {
			label = "  Routes       "
		}
		if _, err := netip.ParseAddr(r.Via); err == nil {
			hop = "via " + r.Via
		}
		if r.Pending {
			hop = "pending: no IPv6 router on the home LAN yet"
		}
		fmt.Fprintf(out, "%s%s %s\n", label, clean(r.Dest), clean(hop))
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
