package plan

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// LocalIPv6 says what happens to local IPv6 in Full mode when the home LAN has none.
type LocalIPv6 string

const (
	// BlockIPv6 blocks local IPv6 outside the tunnel when the home LAN has none.
	BlockIPv6 LocalIPv6 = "block"
	// AllowIPv6 lets local IPv6 leave through the physical network when the home LAN has none.
	AllowIPv6 LocalIPv6 = "allow"
)

// Valid reports whether v is a known local IPv6 setting.
func (v LocalIPv6) Valid() bool { return v == BlockIPv6 || v == AllowIPv6 }

// UnmarshalText rejects anything but "", block and allow.
func (v *LocalIPv6) UnmarshalText(b []byte) error {
	if s := LocalIPv6(b); s != "" && !s.Valid() {
		return fmt.Errorf("local_ipv6 must be %q or %q", BlockIPv6, AllowIPv6)
	}
	*v = LocalIPv6(b)
	return nil
}

// IPv6BlockPrefixes are the non-link-local IPv6 ranges blocked in Full mode when the home LAN has none:
// global unicast, NAT64 and unique-local, leaving loopback, link-local and multicast open.
var IPv6BlockPrefixes = []netip.Prefix{
	netip.MustParsePrefix("2000::/3"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("fc00::/7"),
}

// IPv6Route is a Full-mode IPv6 default as a /1, so it beats any default without replacing it.
type IPv6Route struct {
	Dest string
	// Probe is an address inside Dest for `route get` checks.
	Probe string
}

var IPv6Default = []IPv6Route{{"::/1", "2000::1"}, {"8000::/1", "8000::1"}}

// RouterAdvertLifetime is the router lifetime of an ICMPv6 Router Advertisement (RFC 4861 section 4.2) received
// with hopLimit. False when msg is not a valid RA; a hop limit below 255 means it came from off the link.
func RouterAdvertLifetime(msg []byte, hopLimit int) (time.Duration, bool) {
	if len(msg) < 16 || msg[0] != 134 || msg[1] != 0 || hopLimit != 255 {
		return 0, false
	}
	return time.Duration(binary.BigEndian.Uint16(msg[6:8])) * time.Second, true
}

// HomePrefix is an advertised IPv6 network this Device takes an address in. Lifetimes are in seconds, all ones for ever.
type HomePrefix struct {
	Prefix           netip.Prefix
	OnLink           bool
	Valid, Preferred uint32
}

const (
	raHeaderLen       = 16
	raPrefixOption    = 3
	raPrefixOptionLen = 32
	raOnLink          = 0x80
	raAutonomous      = 0x40
)

var homeIPv6Ranges = []netip.Prefix{netip.MustParsePrefix("2000::/3"), netip.MustParsePrefix("fc00::/7")}

// HomePrefixes are the prefixes in a Router Advertisement that offer an address (RFC 4862 section 5.5.3) and are a
// single /64 of global or unique-local space. Larger ranges could draw in traffic that is not for the home LAN.
func HomePrefixes(msg []byte) []HomePrefix {
	return prefixOptions(msg, func(p HomePrefix, flags byte) bool {
		return p.Prefix.Bits() == 64 && flags&raAutonomous != 0 && p.Preferred <= p.Valid
	})
}

// widestSite is the largest range one home is given.
const widestSite = 48

// AdvertisedPrefixes are the prefixes in a Router Advertisement that an address on its link can come from, DHCPv6 included. Their
// router is the one to send that address's traffic to. A valid lifetime of 0 withdraws a prefix.
func AdvertisedPrefixes(msg []byte) []HomePrefix {
	return prefixOptions(msg, func(p HomePrefix, flags byte) bool {
		return p.Prefix.Bits() >= widestSite && flags&(raOnLink|raAutonomous) != 0
	})
}

func prefixOptions(msg []byte, keep func(p HomePrefix, flags byte) bool) []HomePrefix {
	if len(msg) < raHeaderLen {
		return nil
	}
	var out []HomePrefix
	for o := msg[raHeaderLen:]; len(o) > 0; {
		if len(o) < 2 || o[1] == 0 || len(o) < int(o[1])*8 {
			return nil
		}
		opt := o[:int(o[1])*8]
		o = o[len(opt):]
		if opt[0] != raPrefixOption {
			continue
		}
		if len(opt) != raPrefixOptionLen {
			return nil
		}
		p := HomePrefix{
			Prefix: netip.PrefixFrom(netip.AddrFrom16([16]byte(opt[16:])), int(opt[2])).Masked(),
			OnLink: opt[3]&raOnLink != 0,
			Valid:  binary.BigEndian.Uint32(opt[4:]), Preferred: binary.BigEndian.Uint32(opt[8:]),
		}
		inRange := func(r netip.Prefix) bool { return r.Bits() <= p.Prefix.Bits() && r.Contains(p.Prefix.Addr()) }
		if slices.ContainsFunc(homeIPv6Ranges, inRange) && keep(p, opt[3]) {
			out = append(out, p)
		}
	}
	return out
}

// ValidFor is the valid lifetime to give an address with remaining seconds left, 0 for a new one. A forged
// advertisement cannot cut it below two hours (RFC 4862 section 5.5.3).
func (p HomePrefix) ValidFor(remaining uint32) uint32 {
	const twoHours = 2 * 60 * 60
	if p.Valid > twoHours || p.Valid > remaining {
		return p.Valid
	}
	return min(remaining, twoHours)
}
