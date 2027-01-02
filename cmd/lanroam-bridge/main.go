package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strconv"

	"github.com/applied-chaos/lanroam/internal/bridge"
	"github.com/applied-chaos/lanroam/internal/safetext"
	"github.com/applied-chaos/lanroam/internal/version"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const usage = `Usage: lanroam-bridge [command]

With no command, runs the bridge.

Commands:
  status   show the role, whether the kernel matches the desired state, and each peer's last handshake
  health   check that the kernel matches the desired state
  version  show the version
  help     show this text
`

var openWRTInitScript = "/etc/init.d/lanroam"

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(safetext.JSONWriter(os.Stderr), nil)))
	os.Exit(runCommand(os.Args[1:], os.Stdout, os.Stderr))
}

func runCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if err := run(); err != nil {
			slog.Error("bridge failed", "err", err)
			return 1
		}
		return 0
	}
	if len(args) > 1 {
		_, _ = fmt.Fprintf(stderr, "%s takes no arguments\n\n%s", args[0], usage)
		return 2
	}
	switch args[0] {
	case "version":
		_, _ = fmt.Fprintln(stdout, versionLine())
	case "help", "--help", "-h":
		_, _ = fmt.Fprint(stdout, usage)
	case "health":
		if code, ok := viaOpenWRTInit("health", stdout, stderr); ok {
			return code
		}
		var role bridge.Role
		err := withKernel(func(k bridge.Kernel, s settings) (err error) {
			role, err = health(k, s)
			return err
		})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "unhealthy:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, role)
	case "status":
		if code, ok := viaOpenWRTInit("bridge_status", stdout, stderr); ok {
			return code
		}
		if err := withKernel(func(k bridge.Kernel, s settings) error { return status(k, s, stdout) }); err != nil {
			_, _ = fmt.Fprintln(stderr, "unhealthy:", err)
			return 1
		}
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	return 0
}

// viaOpenWRTInit runs the init script's action when the service's settings are not all in the environment, as in a plain
// OpenWRT shell. The script always sets both, so it does not come back here.
func viaOpenWRTInit(action string, stdout, stderr io.Writer) (code int, ok bool) {
	if os.Getenv("LANROAM_HOST_BRIDGE") != "" && os.Getenv("LANROAM_DATA_DIR") != "" {
		return 0, false
	}
	if _, err := os.Stat(openWRTInitScript); err != nil {
		return 0, false
	}
	cmd := exec.Command(openWRTInitScript, action)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		_, _ = fmt.Fprintln(stderr, err)
		return 1, true
	}
	return cmd.ProcessState.ExitCode(), true
}

type settings struct {
	dataDir, hostBridge, desiredFile, adminURL string
	port                                       int
	blockDHCP                                  bool
}

func loadSettings() (settings, error) {
	s := settings{
		dataDir:     env("LANROAM_DATA_DIR", "/data"),
		hostBridge:  os.Getenv("LANROAM_HOST_BRIDGE"),
		desiredFile: os.Getenv("LANROAM_DESIRED_STATE_FILE"),
		adminURL:    os.Getenv("LANROAM_ADMIN_URL"),
	}
	var err error
	if s.port, err = strconv.Atoi(env("LANROAM_WG_LISTEN_PORT", "51820")); err != nil {
		return s, fmt.Errorf("LANROAM_WG_LISTEN_PORT: %w", err)
	}
	if v := os.Getenv("LANROAM_BLOCK_DHCP"); v != "" {
		if s.blockDHCP, err = strconv.ParseBool(v); err != nil {
			return s, fmt.Errorf("LANROAM_BLOCK_DHCP: %w", err)
		}
	}
	return s, nil
}

func (s settings) config(key wgtypes.Key) bridge.Config {
	return bridge.Config{PrivateKey: key, ListenPort: s.port, HostBridge: s.hostBridge, BlockDHCP: s.blockDHCP, DataDir: s.dataDir}
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func versionLine() string { return "lanroam-bridge " + version.String() }
