package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/safetext"
	"github.com/applied-chaos/lanroam/internal/version"
)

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
	localDNSWarning         = "No home DNS server: lookups use this computer's usual DNS."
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
