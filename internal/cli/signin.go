package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/applied-chaos/lanroam/internal/ipc"
	"github.com/applied-chaos/lanroam/internal/signin"
)

func signInAgain(ctx context.Context, c *ipc.Client, ref string, out io.Writer, env Env) error {
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	var hits []ipc.NetworkInfo
	for _, n := range st.Networks {
		if strings.EqualFold(n.NetworkID, ref) || strings.EqualFold(n.Network, ref) {
			hits = append(hits, n)
		}
	}
	switch {
	case len(hits) == 0:
		return fmt.Errorf("no such network: %s; to join one, run \"lanroam login\" on its own", ref)
	case len(hits) > 1:
		return fmt.Errorf("network name %q is ambiguous; use its ID", ref)
	}
	n := hits[0]
	if n.SignIn == nil {
		fmt.Fprintf(out, "%s does not ask you to sign in again.\n", clean(n.Network))
		return nil
	}
	u := signin.SafeURL(st.Server, n.SignIn.URL)
	if u == "" {
		return errors.New("the server sent no sign-in address that is https on " + st.Server + ", so it was not opened")
	}
	fmt.Fprintf(out, "Open %s\nto sign in.\n", u)
	switch {
	case n.TrafficBlocked:
		fmt.Fprintf(out, "Traffic is blocked, so this computer cannot load that page. Run \"lanroam down\", sign in, then \"%s\", or open the address on another device.\n", clean(ipc.Command("up", n.Network, n.NetworkID)))
		return nil
	case env.OpenURL != nil && env.OpenURL(u) == nil:
		fmt.Fprintln(out, "Opened your browser.")
	}
	switch {
	case !n.SignIn.Blocked:
	case n.ConnectsAgain:
		fmt.Fprintf(out, "%s connects again by itself after you sign in.\n", clean(n.Network))
	default:
		fmt.Fprintf(out, "Connect again after you sign in: run \"%s\".\n", clean(ipc.Command("up", n.Network, n.NetworkID)))
	}
	return nil
}

func signInWarning(n ipc.NetworkInfo) string {
	return fmt.Sprintf("Sign in again by %s to stay connected: run %s. Signing in while you are connected needs nothing else.",
		n.SignIn.DueAt.Local().Format("2 Jan 2006 15:04"), clean(ipc.Command("login", n.Network, n.NetworkID)))
}

func signInDueSoon(n ipc.NetworkInfo) bool { return n.SignIn != nil && n.SignIn.DueSoon }
