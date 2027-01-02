package testadmin_test

import (
	"context"
	"testing"

	"github.com/applied-chaos/lanroam/internal/admin"
	"github.com/applied-chaos/lanroam/internal/plan"
	"github.com/applied-chaos/lanroam/internal/psk"
	"github.com/applied-chaos/lanroam/internal/testadmin"
)

func TestFakeAdminAndClientFollowThePinnedContract(t *testing.T) {
	a := testadmin.NewWith(testadmin.Contract(t))
	defer a.Close()
	ctx := context.Background()
	cl := admin.New(a.URL, nil).WithVersion("1.2.3")
	_, kem, _ := psk.Generate()
	ct, _, _ := psk.Encapsulate(a.BridgeKEM, psk.Peers{})

	if _, err := cl.RequestDeviceCode(ctx, "laptop", "linux", "1.2.3", "machine-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.ExchangeDeviceCode(ctx, "dc-1"); !admin.IsCode(err, "authorization_pending") {
		t.Fatalf("pending: %v", err)
	}
	a.Approve()
	tok, err := cl.ExchangeDeviceCode(ctx, "dc-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.RegisterDevice(ctx, tok.AccessToken, "pub", kem); err != nil {
		t.Fatal(err)
	}
	if err := cl.SubmitPSK(ctx, tok.AccessToken, a.BridgeKEM, ct); err != nil {
		t.Fatal(err)
	}
	if p, err := cl.Profile(ctx, tok.AccessToken); err != nil || p.PSK != ct || p.BridgeKEMPublicKey != a.BridgeKEM || p.LocalIPv6 != plan.BlockIPv6 {
		t.Fatalf("profile: %+v %v", p, err)
	}
	if got, err := cl.SetRouteMode(ctx, tok.AccessToken, admin.Routing{RouteMode: plan.Full, LocalIPv6: plan.AllowIPv6}); err != nil || got.LocalIPv6 != plan.AllowIPv6 {
		t.Fatalf("set route mode local_ipv6: %+v %v", got, err)
	}
	if p, err := cl.Profile(ctx, tok.AccessToken); err != nil || p.LocalIPv6 != plan.AllowIPv6 {
		t.Fatalf("profile after allow: %+v %v", p, err)
	}
	if err := cl.SubmitPSK(ctx, tok.AccessToken, "stale", ct); !admin.IsCode(err, "stale_bridge_key") {
		t.Fatalf("stale: %v", err)
	}
	rot, err := cl.Refresh(ctx, tok.RefreshToken, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Refresh(ctx, "bogus", ""); !admin.IsUnauthorized(err) {
		t.Fatalf("bogus refresh: %v", err)
	}
	if err := cl.RevokeDevice(ctx, rot.AccessToken); err != nil {
		t.Fatal(err)
	}

	a.AddToken("tok", 1)
	if _, err := cl.ExchangeEnrolmentToken(ctx, "tok", "pub", kem, "box", "linux", "1.2.3", "machine-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.ExchangeEnrolmentToken(ctx, "tok", "pub", kem, "box", "linux", "1.2.3", ""); !admin.IsCode(err, "invalid_grant") {
		t.Fatalf("used token: %v", err)
	}

	a.Lock()
	a.MinClient, a.RecClient = "2.0.0", "2.1.0"
	a.Unlock()
	if _, err := cl.Profile(ctx, tok.AccessToken); err == nil {
		t.Fatal("want 426")
	} else if _, ok := admin.IsUpdateRequired(err); !ok {
		t.Fatalf("426: %v", err)
	}

	a.Lock()
	a.MinClient, a.QuotaFull = "", true
	a.Unlock()
	if _, err := cl.RegisterDevice(ctx, tok.AccessToken, "pub", kem); err == nil {
		t.Fatal("want 403")
	}
}

func TestSettingsChangeSafelyWhileAClientCalls(t *testing.T) {
	a := testadmin.NewWith(testadmin.Contract(t))
	defer a.Close()
	a.Approve()
	ctx := context.Background()
	cl := admin.New(a.URL, nil).WithVersion("1.2.3")
	tok, err := cl.ExchangeDeviceCode(ctx, "dc-1")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for range 50 {
			if _, err := cl.RegisterDevice(ctx, tok.AccessToken, "pub", ""); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for running := true; running; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			running = false
		default:
			a.Quietly(func() { a.DeviceAddr = "100.96.0.3" })
		}
	}
}
