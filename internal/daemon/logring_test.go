package daemon_test

import (
	"context"
	"fmt"
	"log"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
)

func TestLogRingKeepsTheLastLinesWithLevels(t *testing.T) {
	t.Parallel()
	r := daemon.NewLogRing(3)
	l := log.New(r, "", log.LstdFlags)
	l.Print("connecting")
	l.Print("home: reconnect failed: timeout")
	l.Print("c")
	l.Print("d")
	got := r.Lines()
	if len(got) != 3 || got[0].Msg != "home: reconnect failed: timeout" || got[0].Level != "error" || got[2].Msg != "d" || got[2].Level != "info" {
		t.Fatalf("%+v", got)
	}
	if got[2].Time == "" {
		t.Fatal("no time")
	}
}

func TestLogsEndpointReturnsTheRing(t *testing.T) {
	t.Parallel()
	ring := daemon.NewLogRing(10)
	e := newEnv(t, func(c *daemon.Config) { c.Logs = ring })
	_, _ = fmt.Fprint(ring, "2026/12/15 09:12:01 hello\n")
	got, err := e.client.Logs(context.Background())
	if err != nil || len(got) != 1 || got[0].Msg != "hello" || got[0].Time != "09:12:01" {
		t.Fatalf("%+v %v", got, err)
	}
}
