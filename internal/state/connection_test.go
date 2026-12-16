package state

import (
	"strings"
	"testing"
)

func testDevice() Device {
	k := Key{1}.String()
	return Device{PrivateKey: k, PSK: &PSK{Current: Key{3}.String()}, Profile: Profile{Endpoint: "203.0.113.9:51820", BridgePublicKey: Key{2}.String(), DeviceAddress: "100.96.0.2/16", BridgeAddress: "100.96.0.1"}}
}

func TestConnectionDefaultsAndParses(t *testing.T) {
	c, err := testDevice().Connection()
	if err != nil {
		t.Fatal(err)
	}
	if c.MTU != DefaultMTU || c.Keepalive != DefaultKeepalive || c.Device.String() != "100.96.0.2" || c.Endpoint.Port() != 51820 {
		t.Fatalf("%+v", c)
	}
}

func TestConnectionRejectsBadProfiles(t *testing.T) {
	for want, mod := range map[string]func(*Device){
		"device key":     func(d *Device) { d.PrivateKey = "priv" },
		"bridge public":  func(d *Device) { d.Profile.BridgePublicKey = "" },
		"endpoint":       func(d *Device) { d.Profile.Endpoint = "bridge.example.com:51820" },
		"device address": func(d *Device) { d.Profile.DeviceAddress = "fd00::1" },
		"bridge address": func(d *Device) { d.Profile.BridgeAddress = "x" },
		"preshared key":  func(d *Device) { d.PSK = nil },
		"mtu":            func(d *Device) { d.Profile.MTU = 100 },
		"keepalive":      func(d *Device) { d.Profile.Keepalive = -1 },
	} {
		d := testDevice()
		mod(&d)
		if _, err := d.Connection(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}
}

func TestConnectionAcceptsAnIPv6Endpoint(t *testing.T) {
	d := testDevice()
	d.Profile.Endpoint = "[2001:db8:113::1]:51820"
	c, err := d.Connection()
	if err != nil || c.Endpoint.String() != "[2001:db8:113::1]:51820" {
		t.Fatalf("%v %v", c.Endpoint, err)
	}
}
