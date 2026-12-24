package bridge

import "github.com/vishvananda/netlink"

// SetPortForwarding stands in for the loop guard, in the calling thread's namespace.
func SetPortForwarding(name string, forwarding bool) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return routeSockets(nil).setBridgePortState(l.Attrs().Index, forwarding)
}
