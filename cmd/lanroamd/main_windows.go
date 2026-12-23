package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/applied-chaos/lanroam/internal/private"
)

const usage = `usage: lanroamd [command]

  (no command)               run in this console
  install [--user NAME]      install or repair the Windows service and start it;
                             NAME, or a SID, joins the lanroam group
  uninstall [--purge]        remove the service; --purge also deletes its state,
                             logs and the lanroam group`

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
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	member := fs.String("user", "", "")
	purge := fs.Bool("purge", false, "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return true, errors.New(usage)
	}
	switch args[0] {
	case "install":
		return true, install(*member)
	case "uninstall":
		return true, uninstall(*purge)
	}
	return true, errors.New(usage)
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
	defer func() { _ = f.Close() }()
	err = serve(ctx, f, ready)
	if err != nil {
		log.Printf("stopped: %v", err)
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
				status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			}
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				if tick == nil {
					t := time.NewTicker(stopWait / 4)
					defer t.Stop()
					tick = t.C
					status <- stopping
					cancel()
				}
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
