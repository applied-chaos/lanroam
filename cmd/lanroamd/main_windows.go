package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/applied-chaos/lanroam/internal/private"
	"github.com/applied-chaos/lanroam/internal/safetext"
)

const usage = `usage: lanroamd [command]

  (no command)               run in this console
  install [--user NAME | --session-user]
                             install or repair the service and network adapter;
                             NAME, a SID, or whoever is signed in to this
                             session joins the lanroam group. Exit code 3010
                             means Windows must restart to finish
  stop                       stop the service, for an upgrade
  check-folder DIR           refuse an install folder that ordinary users
                             can change, for the installer
  uninstall [--purge]        remove both; --purge also deletes the state,
                             logs and the lanroam group`

// errRestart means everything is installed, but Windows must restart before the network adapter works.
var errRestart = errors.New("restart Windows to finish installing the LANRoam network adapter")

func exitCode(err error) int {
	if errors.Is(err, errRestart) {
		return int(windows.ERROR_SUCCESS_REBOOT_REQUIRED)
	}
	return 1
}

func osMain(args []string) (handled bool, err error) {
	if service, err := svc.IsWindowsService(); err != nil || service {
		if err != nil {
			return true, err
		}
		return true, svc.Run(serviceName, &winService{run: runService})
	}
	if len(args) == 0 {
		return false, nil
	}
	run, err := command(args[0], args[1:])
	if err != nil {
		return true, err
	}
	return true, run()
}

// command parses a subcommand. Each takes only its own flags, so that "stop --purge" is a mistake and not a stop.
func command(name string, args []string) (run func() error, err error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	operands := 0
	switch name {
	case "install":
		member, session := fs.String("user", "", ""), fs.Bool("session-user", false, "")
		run = func() error { return install(*member, *session) }
	case "stop":
		run = stop
	case "check-folder":
		operands = 1
		run = func() error { return checkFolder(fs.Arg(0)) }
	case "uninstall":
		purge := fs.Bool("purge", false, "")
		run = func() error { return uninstall(*purge) }
	default:
		return nil, errors.New(usage)
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != operands {
		return nil, errors.New(usage)
	}
	return run, nil
}

func removeSocket(string) {}

// dataDir holds everything the service writes. It asks Windows, because a user can change the ProgramData variable.
func dataDir() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "LANRoam"), nil
}

func stateDir() (string, error) {
	if dir := os.Getenv("LANROAM_STATE_DIR"); dir != "" {
		return dir, nil
	}
	dir, err := dataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "state"), private.Dir(dir)
}

// stopWait is how long Windows is told each step of a stop may take.
const stopWait = 10 * time.Second

type winService struct {
	run func(ctx context.Context, ready func()) error
}

func runService(ctx context.Context, ready func()) error {
	dir, err := dataDir()
	if err != nil {
		return err
	}
	logs := filepath.Join(dir, "logs")
	if err := errors.Join(private.Dir(dir), private.Dir(logs)); err != nil {
		return err
	}
	f, err := openLog(filepath.Join(logs, "lanroamd.log"), maxLog)
	if err != nil {
		return err
	}
	defer func() {
		slog.SetDefault(slog.New(slog.NewJSONHandler(safetext.JSONWriter(os.Stderr), nil)))
		_ = f.Close()
	}()
	err = serve(ctx, f, ready)
	if err != nil {
		slog.Error("stopped", "err", err)
	}
	return err
}

// Execute runs the daemon under the service manager. A failure is reported as an error exit, which triggers a restart.
func (s *winService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: uint32((30 * time.Second).Milliseconds())}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- s.run(ctx, func() { close(ready) }) }()

	var tick <-chan time.Time
	stopping := svc.Status{State: svc.StopPending, WaitHint: uint32(stopWait.Milliseconds())}
	for {
		select {
		case <-ready:
			ready = nil
			if tick == nil {
				status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptPreShutdown | svc.AcceptShutdown}
			}
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.PreShutdown, svc.Shutdown:
				if tick == nil {
					t := time.NewTicker(stopWait / 4)
					defer t.Stop()
					tick = t.C
					status <- stopping
					cancel()
				}
			default: // Windows sends only the controls accepted above
			}
		case <-tick:
			// Undoing routes can take a while; a changing checkpoint tells Windows it is not stuck.
			stopping.CheckPoint++
			status <- stopping
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		}
	}
}

func elevated() error {
	self, err := private.Current()
	if err != nil {
		return err
	}
	if !self.Trusted {
		return fmt.Errorf("run this from an elevated prompt: %w", os.ErrPermission)
	}
	return nil
}
