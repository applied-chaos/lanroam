package bridge

import (
	"net/netip"
	"slices"
	"testing"
)

func TestLANPrefixesMaskAndSkipLinkLocal(t *testing.T) {
	got := LANPrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.168.1.10/24"),
		netip.MustParsePrefix("fe80::1/64"),
		netip.MustParsePrefix("2001:db8::5/64"),
		netip.MustParsePrefix("192.168.1.20/24"),
	})
	want := []string{"192.168.1.0/24", "2001:db8::/64"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestStatusFrameCarriesHostBridgeLAN(t *testing.T) {
	s, k, _, _ := probeRig(t)
	k.LAN = []netip.Prefix{netip.MustParsePrefix("10.0.0.7/24")}
	if got := s.status().LANPrefixes; !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Errorf("lan_prefixes %v", got)
	}
}

func TestStatusAndHelloReportVersionAndInstallMode(t *testing.T) {
	s, _, _, _ := probeRig(t)
	s.cfg.Version, s.cfg.InstallMode = "1.4.2", "docker"
	if st := s.status(); st.BridgeVersion != "1.4.2" || st.InstallMode != "docker" {
		t.Fatalf("status: %+v", st)
	}
	if h := s.hello(); h.BridgeVersion != "1.4.2" || h.InstallMode != "docker" {
		t.Fatalf("hello: %+v", h)
	}
}

func TestNonReleaseBuildsReportABareVersionOrNone(t *testing.T) {
	s, _, _, _ := probeRig(t)
	for in, want := range map[string][2]string{"v1.4.2": {"1.4.2", "1.4.2"}, "1.4.2-rc.1": {"1.4.2-rc.1", "1.4.2-rc.1"}, "develop": {"", "0.0.0-dev"}, "dev": {"", "0.0.0-dev"}} {
		s.cfg.Version = in
		if got := s.status().BridgeVersion; got != want[0] {
			t.Errorf("status(%q) = %q, want %q", in, got, want[0])
		}
		if got := s.hello().BridgeVersion; got != want[1] {
			t.Errorf("hello(%q) = %q, want %q", in, got, want[1])
		}
	}
}

func TestStatusAndHelloReportHostName(t *testing.T) {
	s, _, _, _ := probeRig(t)
	if s.status().HostName != "" || s.hello().HostName != "" {
		t.Fatal("host name reported without being set")
	}
	s.cfg.HostName = "pi-hole"
	if s.status().HostName != "pi-hole" || s.hello().HostName != "pi-hole" {
		t.Fatalf("status %+v hello %+v", s.status(), s.hello())
	}
}

func TestStatusReportsAPeersAddressWithoutItsPort(t *testing.T) {
	s, k := newApplySyncer(t, nil)
	dev := newDevice(t)
	s.applyState(bridgeState(t, dev))
	k.SetEndpoint(dev, netip.MustParseAddrPort("203.0.113.5:40123"))
	if st := s.status(); len(st.Peers) != 1 || st.Peers[0].Endpoint != "203.0.113.5" {
		t.Fatalf("peers %+v", st.Peers)
	}
}
