package macos

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/applied-chaos/lanroam/internal/journal"
)

const (
	cmdIfconfig = "/sbin/ifconfig"
	cmdIpconfig = "/usr/sbin/ipconfig"
	cmdRoute    = "/sbin/route"
	cmdNetstat  = "/usr/sbin/netstat"
	cmdNdp      = "/usr/sbin/ndp"
	cmdScutil   = "/usr/sbin/scutil"
	cmdArp      = "/usr/sbin/arp"
	cmdPing     = "/sbin/ping"
)

// Runner runs a system command, returning its combined output.
type Runner interface {
	Run(ctx context.Context, stdin, name string, args ...string) (string, error)
}

// CommandError is a failed system command with what it printed.
type CommandError struct {
	Cmd    string
	Output string
	Err    error
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("%s: %v: %s", e.Cmd, e.Err, strings.TrimSpace(e.Output))
}

func (e *CommandError) Unwrap() error { return e.Err }

type execRunner struct{}

func (execRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), &CommandError{Cmd: strings.Join(append([]string{name}, args...), " "), Output: string(out), Err: err}
	}
	return string(out), nil
}

type command struct {
	stdin string
	name  string
	args  []string
}

var (
	errRouteRefused      = errors.New("route change refused")
	errNoPhysicalGateway = errors.New("no physical default gateway to pin the WireGuard endpoint to")
)

func (b *Backend) run(ctx context.Context, c command) (string, error) {
	out, err := b.Runner.Run(ctx, c.stdin, c.name, c.args...)
	// route exits 0 even when the kernel refuses the change.
	if err == nil && c.name == cmdRoute && strings.Contains(out, "route: writing to routing socket: ") {
		err = &CommandError{Cmd: strings.Join(append([]string{c.name}, c.args...), " "), Output: out, Err: errRouteRefused}
	}
	return out, err
}

func (s *session) tool(ctx context.Context, name string, args ...string) (string, error) {
	return s.b.run(ctx, command{name: name, args: args})
}

// apply journals the change before making it, so a crash in between still gets undone.
func (s *session) apply(ctx context.Context, op journal.Op, do command) error {
	_, _, err := s.applyID(ctx, op, do)
	return err
}

func (s *session) applyID(ctx context.Context, op journal.Op, do command) (uint64, string, error) {
	op.Network = s.spec.Network
	id, err := s.spec.Journal.Record(op)
	if err != nil {
		return 0, "", err
	}
	out, err := s.b.run(ctx, do)
	if errors.Is(err, errRouteRefused) {
		// Nothing changed, and undo could hit someone else's route to the same place.
		err = errors.Join(err, s.spec.Journal.Complete(id))
	}
	return id, out, err
}
