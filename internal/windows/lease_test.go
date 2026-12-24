package windows

import "testing"

func TestParseLease(t *testing.T) {
	l, ok := parseLease("10.9.8.50", "255.255.255.0", "10.9.8.1", "10.9.8.1 1.1.1.1,junk", "Home.LAN")
	if !ok || l.Subnet.String() != "10.9.8.0/24" || l.Router.String() != "10.9.8.1" || len(l.DNS) != 2 || l.Domain != "home.lan" {
		t.Errorf("lease %+v ok=%v", l, ok)
	}
	for _, bad := range [][3]string{
		{"0.0.0.0", "255.255.255.0", "10.9.8.1"}, {"", "", ""}, {"10.9.8.50", "255.255.255.0", ""}, {"10.9.8.50", "255.0.255.0", "10.9.8.1"},
		{"169.254.1.1", "255.255.0.0", "10.9.8.1"}, {"10.9.8.50", "255.255.255.0", "0.0.0.0"},
	} {
		if l, ok := parseLease(bad[0], bad[1], bad[2], "", ""); ok {
			t.Errorf("%v accepted as %+v", bad, l)
		}
	}
}
