package daemon_test

import (
	"context"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
)

func TestServerSettingPersistsAndIsUsedByLogin(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(c *daemon.Config) { c.AdminURL = "http://127.0.0.1:1" })
	st, _ := e.client.Status(ctx)
	if st.Server != "http://127.0.0.1:1" {
		t.Fatalf("default %q", st.Server)
	}
	if err := e.client.SetServer(ctx, e.admin.URL+"/"); err != nil {
		t.Fatal(err)
	}
	e.admin.AddToken("lre_srv", 1)
	if _, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "lre_srv", Name: "box", OS: "linux"}); err != nil {
		t.Fatalf("login must use the saved server: %v", err)
	}

	e.start(func(c *daemon.Config) { c.AdminURL = "http://127.0.0.1:1" })
	st, _ = e.client.Status(ctx)
	if st.Server != e.admin.URL {
		t.Fatalf("after restart %q, want %q", st.Server, e.admin.URL)
	}
}

func TestServerSettingIsRefusedWhileSignedIn(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	e.admin.AddToken("lre_in", 1)
	if _, err := e.client.LoginToken(ctx, ipc.TokenLogin{Token: "lre_in", Name: "box", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	if err := e.client.SetServer(ctx, "https://admin.lanroam.dev"); err == nil {
		t.Fatal("changing the server with a network enrolled must be refused")
	}
}

func TestServerSettingRejectsOddURLsAndEmptyResets(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, nil)
	for _, bad := range []string{"ftp://x", "https://x y", "https://x;rm", "admin.lanroam.dev", "https://"} {
		if err := e.client.SetServer(ctx, bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if err := e.client.SetServer(ctx, "https://admin.lanroam.dev"); err != nil {
		t.Fatal(err)
	}
	if err := e.client.SetServer(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.client.Status(ctx); st.Server != e.admin.URL {
		t.Fatalf("reset gave %q, want the configured default %q", st.Server, e.admin.URL)
	}
}
