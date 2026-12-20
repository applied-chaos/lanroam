package bridge

import "testing"

func TestFreeBSDReportsALoopPausedPortUp(t *testing.T) {
	ifs, err := parseIfconfig([]byte("lrb1001: flags=1008802<BROADCAST,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n" +
		"\tvxlan vni 1001 local 100.96.0.1:4789 remote 100.96.0.3:4789\n\tgroups: vxlan lanroam\n"))
	if err != nil {
		t.Fatal(err)
	}
	if remotePorts(ifs)[1001].Up {
		t.Fatal("a port taken down by hand reported up")
	}
	pausedPorts.Store("lrb1001", true)
	defer pausedPorts.Delete("lrb1001")
	if !remotePorts(ifs)[1001].Up {
		t.Fatal("the reconciler would undo the loop guard's pause")
	}
}
