package cli_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/applied-chaos/lanroam/internal/cli"
	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/testsock"
)

func TestUnexpectedArgumentsAreRefusedBeforeAnythingIsDone(t *testing.T) {
	r := joined(t)
	for _, args := range [][]string{
		{"down", "Home"}, {"networks", "Home"}, {"networks", "--json", "Home"}, {"status", "Home"}, {"version", "x"},
		{"diag", "bundle.json"}, {"set", "mode", "Home", "subnet", "10.0.0.0/8"}, {"up", "Home", "Office"}, {"logout", "Home", "Office"},
	} {
		code, out, errs := r.run(args...)
		if code != 2 || out != "" || !strings.Contains(errs, "usage: lanroam") {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}
	if _, out, _ := r.run("status"); !strings.Contains(out, " connected ") || !strings.Contains(out, " full ") {
		t.Errorf("something changed:\n%s", out)
	}
}

func TestHelpPrintsTheUsageAndDoesNothing(t *testing.T) {
	r := joined(t)
	for _, args := range [][]string{
		{"--help"}, {"-h"}, {"help"}, {"status", "--help"}, {"login", "-h"}, {"down", "--help"}, {"up", "--help"},
		{"logout", "--help"}, {"set", "--help"}, {"set", "mode", "--help"}, {"diag", "--help"}, {"update", "--help"}, {"version", "--help"},
	} {
		code, out, errs := r.run(args...)
		if code != 0 || errs != "" || !strings.Contains(out, "usage: lanroam") {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}
	if _, out, _ := r.run("status"); !strings.Contains(out, " connected ") {
		t.Errorf("something changed:\n%s", out)
	}
}

func TestStatusSaysToDisconnectBeforeSigningInWhileTrafficIsBlocked(t *testing.T) {
	r := newRig(t)
	r.admin.SetBlockReconnecting(true)
	r.run("login")
	r.run("up")
	r.setSignIn(time.Now().Add(-time.Minute), true, r.admin.SignInURL())
	const want = "Warning      Traffic is blocked: run lanroam down before signing in on this computer."
	if code, out, errs := r.run("status"); code != 0 || !strings.Contains(out, want) || strings.Contains(out, "without LANRoam") {
		t.Fatalf("status %d\n%s\n%s", code, out, errs)
	}
}

func TestDecliningASignInGivesUpOnADaemonThatDoesNotAnswer(t *testing.T) {
	defer cli.SetDeclineTimeout(50 * time.Millisecond)()
	sock := testsock.Path(t)
	ln, err := daemon.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	mux := http.NewServeMux()
	reply := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(s)) }
	}
	mux.HandleFunc("/v1/login", reply(`{"login_id":"l","user_code":"BCDF","expires_in":60}`))
	mux.HandleFunc("/v1/login/l/approval", reply(`{"confirm_id":"c","network":"Home"}`))
	mux.HandleFunc("/v1/login/decline", func(http.ResponseWriter, *http.Request) { <-stop })
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { close(stop); _ = srv.Close() })

	done := make(chan int, 1)
	var out, errs bytes.Buffer
	go func() {
		done <- cli.Run(context.Background(), []string{"login"}, &out, &errs, cli.Env{Socket: sock, Stdin: strings.NewReader("n\n")})
	}()
	select {
	case code := <-done:
		if code == 0 {
			t.Fatalf("login 0\n%s", &out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting")
	}
}
