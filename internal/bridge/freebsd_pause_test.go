package bridge

import "testing"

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
