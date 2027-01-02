package bridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/applied-chaos/lanroam/internal/vxlan"
)

// Runner runs a command with stdin and returns its stdout. Secrets only ever travel on stdin.
type Runner func(stdin []byte, name string, args ...string) ([]byte, error)

// commandTimeout is far longer than any of these commands takes on a busy router.
const commandTimeout = 10 * time.Second

// ExecRunner runs real commands and kills one that hangs; a failure carries the command's stderr, never its stdin.
func ExecRunner(stdin []byte, name string, args ...string) ([]byte, error) {
	return runnerWithin(commandTimeout)(stdin, name, args...)
}

func runnerWithin(timeout time.Duration) Runner {
	return func(stdin []byte, name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.WaitDelay = time.Second // a child that outlives the kill can hold the output open
		cmd.Stdin = bytes.NewReader(stdin)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("gave no answer within %s: %w", timeout, err)
		}
		if err != nil {
			return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
		return out, nil
	}
}

const (
	ifconfigCmd = "/sbin/ifconfig"
	pfctlCmd    = "/sbin/pfctl"
	sysctlCmd   = "/sbin/sysctl"
	wgCmd       = "/usr/local/bin/wg"

	// pfAnchor holds both the rdr and the filter rules; OPNsense's ruleset reaches it through the plugin.
	pfAnchor         = "lanroam"
	passRuleGroup    = "lanroam"
	loopPausedGroup  = "lanroam_paused"
	devicePortPrefix = "lrd"
	// FreeBSD's vxlan has no head-end replication, and a socket takes every VNI on it from any sender. So each tunnel
	// has a local UDP port of its own, and pf redirects only its own peer's VXLAN traffic to it.
	localPortBase  = 40000
	maxLocalPorts  = 4096
	localPortLimit = localPortBase + maxLocalPorts
)

// FreeBSD drives if_wg, if_vxlan, if_bridge and pf through their command-line tools.
type FreeBSD struct {
	run        Runner
	hostBridge string
	devices    devicePortSettings
}

func NewFreeBSD(hostBridge string, run Runner) *FreeBSD {
	return &FreeBSD{run: run, hostBridge: hostBridge}
}

func (*FreeBSD) Close() error { return nil }

func (f *FreeBSD) ifconfigAll() (map[string]*ifInfo, error) {
	out, err := f.run(nil, ifconfigCmd, "-a")
	if err != nil {
		return nil, err
	}
	return parseIfconfig(out)
}

// checkBridgeFilter needs pf to see bridged IP on member ports, for the DHCP blocks, and to pass every other
// EtherType, which pfil_onlyip=1 would drop: beacons and inline-tagged frames among them.
func (f *FreeBSD) checkBridgeFilter() error {
	out, err := f.run(nil, sysctlCmd, "-n", "net.link.bridge.pfil_member", "net.link.bridge.pfil_onlyip")
	if err != nil {
		return err
	}
	if got := strings.Fields(string(out)); !slices.Equal(got, []string{"1", "0"}) {
		return fmt.Errorf("set net.link.bridge.pfil_member=1 and net.link.bridge.pfil_onlyip=0 (now %v)", got)
	}
	return nil
}

func (f *FreeBSD) pfDisabled() (bool, error) {
	out, err := f.run(nil, pfctlCmd, "-si")
	if err != nil {
		return false, err
	}
	return !strings.Contains(string(out), "Status: Enabled"), nil
}

func (f *FreeBSD) Peers() ([]wgtypes.Key, error) {
	ifs, err := f.ifconfigAll()
	if err != nil {
		return nil, err
	}
	wg := ifs[Interface]
	if wg == nil {
		return nil, nil
	}
	var c Current
	if err := f.readWG(wg, &c); err != nil {
		return nil, err
	}
	return slices.Collect(maps.Keys(c.Peers)), nil
}

func (f *FreeBSD) readWG(wg *ifInfo, c *Current) error {
	if !wg.inGroup("wg") {
		return fmt.Errorf("%s exists but is not a WireGuard device, refusing to touch it", Interface)
	}
	dump, err := f.run(nil, wgCmd, "show", Interface, "dump")
	if err != nil {
		return err
	}
	return parseWGDump(dump, c)
}

func (f *FreeBSD) Current() (Current, error) {
	if err := f.checkBridgeFilter(); err != nil {
		return Current{}, err
	}
	ifs, err := f.ifconfigAll()
	if err != nil {
		return Current{}, err
	}
	// FreeBSD's bridge drops non-IP frames only with pf ether rules, which OPNsense's ruleset cannot anchor.
	c := Current{NoBeaconDrop: true, NoTunnelFilter: true, PortPerDevice: true}
	if hb := ifs[f.hostBridge]; hb != nil {
		c.HostBridge = hb.inGroup("bridge")
		c.LAN = hb.addrs
	}
	if c.PFDisabled, err = f.pfDisabled(); err != nil {
		return Current{}, err
	}
	a, err := f.readAnchor()
	if err != nil {
		return Current{}, err
	}
	c.Rules, c.RulesDamaged = a.rules, a.damaged(ifs)
	c.VXLAN = f.sharedState(devicePorts(ifs), a.redirects)
	c.Ports = remotePorts(ifs)
	wg := ifs[Interface]
	if wg == nil {
		return c, nil
	}
	if err := f.readWG(wg, &c); err != nil {
		return Current{}, err
	}
	c.Exists, c.Up, c.MTU = true, wg.up, wg.mtu
	if c.VXLAN.Exists {
		// if_bridge forces members to its MTU and vxlan clears DF so larger frames fragment inside WireGuard;
		// report the planned MTU derived from wg0.
		c.VXLAN.MTU = wg.mtu - vxlan.Overhead
	}
	if a := wg.inet4(); len(a) == 1 {
		c.Address = a[0]
	}
	return c, nil
}

func (f *FreeBSD) ifconfig(args ...string) error {
	_, err := f.run(nil, ifconfigCmd, args...)
	return err
}

func (f *FreeBSD) createVXLAN(name string, vni int, local, remote netip.AddrPort, master string) error {
	out, err := f.run(nil, ifconfigCmd, "vxlan", "create", "vxlanid", strconv.Itoa(vni),
		"vxlanlocal", local.Addr().String(), "vxlanremote", remote.Addr().String(),
		"vxlanlocalport", strconv.Itoa(int(local.Port())), "vxlanremoteport", strconv.Itoa(int(remote.Port())), "-vxlanlearn")
	if err != nil {
		return err
	}
	built := strings.TrimSpace(string(out))
	for _, step := range [][]string{
		{built, "name", name},
		{name, "group", passRuleGroup},
		{master, "addm", name},
		{name, "up"},
	} {
		if err := f.ifconfig(step...); err != nil {
			// an unowned or half-built port would never be planned away
			_ = f.ifconfig(built, "destroy")
			return err
		}
		if step[1] == "name" {
			built = name
		}
	}
	return nil
}

func (f *FreeBSD) destroy(name string) error {
	ifs, err := f.ifconfigAll()
	if err != nil || ifs[name] == nil {
		return err
	}
	return f.ifconfig(name, "destroy")
}

func (f *FreeBSD) Apply(a Action) error {
	if ok, err := f.applyShared(a); ok {
		return err
	}
	switch a := a.(type) {
	case CreatePort:
		return f.createRemotePort(a.Port)
	case DeletePort:
		if err := f.destroy(PortName(a.Port.VNI)); err != nil {
			return err
		}
		return f.reloadRules()
	case SetBridgeRules:
		return f.loadRules(a.Rules)
	case CreateLink:
		return f.ifconfig(Interface, "create")
	case SetMTU:
		return f.ifconfig(Interface, "mtu", strconv.Itoa(a.MTU))
	case SetAddress:
		return f.setAddress(a.Address)
	case ConfigureDevice:
		_, err := f.run([]byte(a.PrivateKey.String()), wgCmd, "set", Interface, "private-key", "/dev/stdin", "listen-port", strconv.Itoa(a.ListenPort))
		return err
	case SetPeer:
		args := []string{"set", Interface, "peer", a.Key.String(), "preshared-key", "/dev/stdin",
			"allowed-ips", netip.PrefixFrom(a.Address, 32).String(), "persistent-keepalive", strconv.Itoa(a.Keepalive)}
		if a.Endpoint.IsValid() {
			args = append(args, "endpoint", a.Endpoint.String())
		}
		_, err := f.run([]byte(a.PSK.String()), wgCmd, args...)
		return err
	case RemovePeer:
		_, err := f.run(nil, wgCmd, "set", Interface, "peer", a.Key.String(), "remove")
		return err
	case LinkUp:
		return f.ifconfig(Interface, "up")
	}
	return fmt.Errorf("unknown action %T", a)
}

func (f *FreeBSD) setAddress(want netip.Prefix) error {
	ifs, err := f.ifconfigAll()
	if err != nil {
		return err
	}
	wg := ifs[Interface]
	if wg == nil {
		return errors.New(Interface + " does not exist")
	}
	for _, a := range wg.inet4() {
		if err := f.ifconfig(Interface, "inet", a.Addr().String(), "-alias"); err != nil {
			return err
		}
	}
	return f.ifconfig(Interface, "inet", want.String(), "alias")
}
