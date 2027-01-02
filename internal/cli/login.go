package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/applied-chaos/lanroam/internal/ipc"
)

// declineTimeout only limits the wait: lanroamd finishes a decline it has been sent.
var declineTimeout = 10 * time.Second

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
	var failed error
	if yes {
		n, err := c.LoginConfirm(ctx, pv.ConfirmID)
		if err == nil {
			return n, nil
		}
		failed = err // nothing here can try it again, so lanroamd must not keep the Device waiting
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), declineTimeout)
	defer cancel()
	err := c.LoginDecline(ctx, pv.ConfirmID)
	if failed != nil {
		return ipc.NetworkInfo{}, failed
	}
	if err != nil {
		return ipc.NetworkInfo{}, err
	}
	return ipc.NetworkInfo{}, errors.New("sign-in not confirmed, nothing was added; to confirm in a script run 'echo y | lanroam login', or use --token")
}
