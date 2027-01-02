package bridge

import (
	"maps"
	"slices"
	"testing"
)

func TestFreeBSDReportsALoopPausedPortUp(t *testing.T) {
	port := func(groups string) Port {
		ifs, err := parseIfconfig([]byte("lrb1001: flags=1008802<BROADCAST,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n" +
			"\tvxlan vni 1001 local 100.96.0.1:4789 remote 100.96.0.3:4789\n\tgroups: " + groups + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return remotePorts(ifs)[1001]
	}
	if port("vxlan lanroam").Up {
		t.Fatal("a port taken down by hand reported up")
	}
	if !port("vxlan lanroam lanroam_paused").Up {
		t.Fatal("the reconciler would undo the loop guard's pause")
	}
}

func TestParseIfconfigSurvivesEmptyFields(t *testing.T) {
	for _, in := range []string{"lo0: flags=8049<UP> metric 0 mtu\n\t   \n", "lo0: flags=8049<UP\n\tinet\n\tvxlan vni\n", "\t\n", "x: \n"} {
		_, _ = parseIfconfig([]byte(in))
	}
}

func TestFreeBSDCountsOnlyTheLANsOwnPortsAsLAN(t *testing.T) {
	ifs := map[string]*ifInfo{
		"bridge0": {members: []string{"igb0", "lrd0", "lrb1001", "lrb1002", "gone0", "unindexed0"}},
		"igb0":    {}, "unindexed0": {},
		"lrd0":    {vxlan: &vxlanInfo{vni: 10}},
		"lrb1001": {vxlan: &vxlanInfo{vni: 1001}},
		"lrb1002": {vxlan: &vxlanInfo{vni: 1002}, groups: []string{loopPausedGroup}},
	}
	index := map[string]int{"igb0": 1, "lrd0": 2, "lrb1001": 3, "lrb1002": 4, "gone0": 5}
	m, err := membersOf(ifs, "bridge0", func(name string) (int, bool) { i, ok := index[name]; return i, ok })
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(m.lan, map[string]int{"igb0": 1}) {
		t.Errorf("LAN ports %v, want only igb0", m.lan)
	}
	if want := []tunnelPort{{"lrb1001", 3, 1001}, {"lrb1002", 4, 1002}}; !slices.Equal(m.tunnels, want) || m.paused["lrb1001"] || !m.paused["lrb1002"] {
		t.Errorf("tunnels %v paused %v, want %v with only lrb1002 paused", m.tunnels, m.paused, want)
	}
	if _, err := membersOf(ifs, "bridge1", nil); err == nil {
		t.Error("a missing host bridge was not reported")
	}
}
