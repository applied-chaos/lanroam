package daemon_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/applied-chaos/lanroam/internal/daemon"
	"github.com/applied-chaos/lanroam/internal/ipc"
)

func TestEveryClientCallCarriesTheBareVersion(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatal(err)
	}
	e.admin.Lock()
	defer e.admin.Unlock()
	if len(e.admin.Versions) < 3 || slices.ContainsFunc(e.admin.Versions, func(v string) bool { return v != "1.2.3" }) {
		t.Fatalf("versions %v", e.admin.Versions)
	}
}

func TestLoginBelowTheMinimumSaysUpdateRequired(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.Lock()
	e.admin.MinClient = "2.0.0"
	e.admin.Unlock()
	e.admin.Approve()
	st, _ := e.client.LoginStart(context.Background(), ipc.LoginRequest{Name: "laptop", OS: "linux"})
	_, err := e.client.LoginWait(context.Background(), st.LoginID)
	if err == nil || !strings.Contains(err.Error(), "update required") || !strings.Contains(err.Error(), "2.0.0") {
		t.Fatalf("err %v", err)
	}
}

func TestUpRefusesWhenAdminRaisesTheMinimum(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login()
	e.admin.Lock()
	e.admin.MinClient, e.admin.RecClient = "2.0.0", "2.1.0"
	e.admin.Unlock()
	if _, err := e.client.Up(context.Background(), "Home"); err == nil || !strings.Contains(err.Error(), "update required") {
		t.Fatalf("err %v", err)
	}
	if e.os.connects != 0 {
		t.Fatal("connected an outdated Client")
	}
	st, _ := e.client.Status(context.Background())
	if !st.UpdateRequired || st.MinVersion != "2.0.0" || st.RecommendedVersion != "2.1.0" {
		t.Fatalf("%+v", st)
	}
}

func TestStatusShowsUpdateAvailableFromTheProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.admin.Lock()
	e.admin.MinClient, e.admin.RecClient = "1.0.0", "1.5.0"
	e.admin.Unlock()
	e.login()
	st, err := e.client.Status(context.Background())
	if err != nil || st.UpdateRequired || !st.UpdateAvailable || st.RecommendedVersion != "1.5.0" {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestDevBuildsSendNoVersionAndAreNeverGated(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.Version = "dev" })
	e.admin.Lock()
	e.admin.MinClient, e.admin.RecClient = "2.0.0", "3.0.0"
	e.admin.Unlock()
	e.login()
	if _, err := e.client.Up(context.Background(), "Home"); err != nil {
		t.Fatalf("dev build gated: %v", err)
	}
	st, err := e.client.Status(context.Background())
	if err != nil || st.UpdateRequired || st.UpdateAvailable {
		t.Fatalf("%+v %v", st, err)
	}
	e.admin.Lock()
	defer e.admin.Unlock()
	if slices.ContainsFunc(e.admin.Versions, func(v string) bool { return v != "" }) {
		t.Fatalf("dev build sent a version: %v", e.admin.Versions)
	}
}

func TestReleaseCandidateBelowTheReleaseIsOfferedIt(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *daemon.Config) { c.Version = "1.2.3-rc.1" })
	e.admin.Lock()
	e.admin.RecClient = "1.2.3"
	e.admin.Unlock()
	e.login()
	st, err := e.client.Status(context.Background())
	if err != nil || !st.UpdateAvailable || st.UpdateRequired {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestAnAccountMinimumAboveTheRecommendedVersionIsOfferedAsAnUpdate(t *testing.T) {
	t.Parallel()
	for rec, want := range map[string]string{"": "1.4.0", "1.3.0": "1.4.0", "1.5.0": "1.5.0"} {
		e := newEnv(t, nil)
		e.admin.Lock()
		e.admin.RecClient = rec
		e.admin.Unlock()
		e.admin.SetUpdateRequired(required(true))
		e.login()
		st, err := e.client.Status(context.Background())
		if err != nil || !st.UpdateAvailable || st.UpdateRequired || st.RecommendedVersion != want {
			t.Errorf("recommended %q: %+v %v", rec, st, err)
		}
	}
}
