package state

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSaveLoadAndRootOnlyModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	d := Device{NetworkID: "n1", NetworkName: "Home", DeviceID: "d1", MACSeed: "d1", PrivateKey: "priv", RefreshToken: "rt", Profile: Profile{RouteMode: "full"}, PendingRouting: &Routing{Mode: "subnet", Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	if err := s.Save(d); err != nil {
		t.Fatal(err)
	}

	got, err := s.List()
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], d) {
		t.Fatalf("got %+v, %v", got, err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode())
	}
	fi, _ := os.Stat(filepath.Join(dir, "devices", "n1.json"))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", fi.Mode())
	}
}

func TestOpenTightensLooseDirAndDeleteIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode())
	}
	_ = s.Save(Device{NetworkID: "n1"})
	for range 2 {
		if err := s.Delete("n1"); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := s.List(); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestNetworkIDCannotEscapeTheDirectory(t *testing.T) {
	s, _ := Open(t.TempDir())
	if err := s.Save(Device{NetworkID: "../x"}); err == nil {
		t.Fatal("want error")
	}
}

func TestPendingRoundTripsAndDeleteIsIdempotent(t *testing.T) {
	s, _ := Open(t.TempDir())
	if _, ok, err := s.GetPending("k1"); ok || err != nil {
		t.Fatal(ok, err)
	}
	p := Pending{Key: "k1", PrivateKey: "priv", PublicKey: "pub", RefreshToken: "rt"}
	if err := s.SavePending(p); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.GetPending("k1"); err != nil || !ok || got.RefreshToken != "rt" {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	for range 2 {
		if err := s.DeletePending("k1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SavePending(Pending{Key: "../x"}); err == nil {
		t.Fatal("want error")
	}
}

func TestLastNetworkRoundTripsAndClears(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if id, err := s.Last(); id != "" || err != nil {
		t.Fatalf("%q %v", id, err)
	}
	if err := s.SetLast("n1"); err != nil {
		t.Fatal(err)
	}
	if id, _ := s.Last(); id != "n1" {
		t.Fatalf("%q", id)
	}
	if err := s.ClearLast(); err != nil {
		t.Fatal(err)
	}
	if id, _ := s.Last(); id != "" {
		t.Fatalf("%q", id)
	}
	if err := s.ClearLast(); err != nil {
		t.Fatalf("clearing twice: %v", err)
	}
}

func TestMACSeedIsBackfilledFromTheDeviceIDOnceAndKept(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	legacyRecord := []byte(`{"network_id":"n1","device_id":"d-uuid"}`)
	if err := os.WriteFile(filepath.Join(dir, "devices", "n1.json"), legacyRecord, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := Open(dir); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "devices", "n1.json"))
		if !strings.Contains(string(b), `"mac_seed":"d-uuid"`) {
			t.Fatalf("not persisted: %s", b)
		}
	}
	d, _, _ := s.Get("n1")
	d.DeviceID = "dev_h3m7q1za"
	if err := s.Save(d); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.Get("n1"); got.MACSeed != "d-uuid" {
		t.Fatalf("seed %q", got.MACSeed)
	}
}

func TestSaveSeedsANewDeviceFromItsID(t *testing.T) {
	s, _ := Open(t.TempDir())
	if err := s.Save(Device{NetworkID: "n1", DeviceID: "dev_a"}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.Get("n1"); got.MACSeed != "dev_a" {
		t.Fatalf("seed %q", got.MACSeed)
	}
}

func TestOlderDeviceFilesBecomePendingRouting(t *testing.T) {
	var d Device
	if err := json.Unmarshal([]byte(`{"network_id":"n1","mode":"subnet","routes":["10.0.0.0/8"],"profile":{}}`), &d); err != nil {
		t.Fatal(err)
	}
	if d.PendingRouting == nil || d.PendingRouting.Mode != "subnet" || len(d.PendingRouting.Routes) != 1 || d.Profile.RouteMode != "full" {
		t.Fatalf("%+v", d)
	}
	if err := json.Unmarshal([]byte(`{"network_id":"n1","profile":{}}`), &d); err != nil || d.Profile.RouteMode != "full" {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestDevicesCanBeSavedAndDeletedWhileListed(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stop, listed := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				listed <- nil
				return
			default:
			}
			if _, err := s.List(); err != nil {
				listed <- err
				return
			}
		}
	}()
	for i := range 100 {
		if err := s.Save(Device{NetworkID: "n1", DeviceID: "d1"}); err != nil {
			t.Errorf("save %d: %v", i, err)
			break
		}
		if i%10 == 9 {
			if err := s.Delete("n1"); err != nil {
				t.Errorf("delete %d: %v", i, err)
				break
			}
		}
	}
	close(stop)
	if err := <-listed; err != nil {
		t.Errorf("list: %v", err)
	}
}
