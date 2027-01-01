package ipc_test

import (
	"testing"

	"github.com/applied-chaos/lanroam/internal/ipc"
)

func TestCommandNeverPutsAShellMetacharacterInFrontOfTheUser(t *testing.T) {
	for name, want := range map[string]string{
		"Home":       "lanroam up Home",
		"Pat's LAN":  `lanroam up "Pat's LAN"`,
		"Büro-2.0":   "lanroam up Büro-2.0",
		"$(reboot)":  "lanroam up net_1",
		"a`id`":      "lanroam up net_1",
		"x; rm y":    "lanroam up net_1",
		`say "hi"`:   "lanroam up net_1",
		"%PATH%":     "lanroam up net_1",
		"-h":         "lanroam up net_1",
		"*":          "lanroam up net_1",
		"two\nlines": "lanroam up net_1",
		"":           "lanroam up net_1",
	} {
		if got := ipc.Command("up", name, "net_1"); got != want {
			t.Errorf("%q: %s", name, got)
		}
	}
}
