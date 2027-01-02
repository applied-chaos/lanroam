package plan_test

import (
	"reflect"
	"testing"

	"github.com/applied-chaos/lanroam/internal/plan"
)

func prefixOption(prefix string, flags byte, valid, preferred uint32) []byte {
	p := pfx(prefix)
	o := []byte{3, 4, byte(p.Bits()), flags,
		byte(valid >> 24), byte(valid >> 16), byte(valid >> 8), byte(valid),
		byte(preferred >> 24), byte(preferred >> 16), byte(preferred >> 8), byte(preferred), 0, 0, 0, 0}
	return append(o, p.Addr().AsSlice()...)
}

func advert(options ...[]byte) []byte {
	ra := append([]byte{134, 0, 0, 0, 64, 0, 7, 8}, make([]byte, 8)...)
	for _, o := range options {
		ra = append(ra, o...)
	}
	return ra
}

func TestHomePrefixesKeepsOnlyUsableHomeNetworks(t *testing.T) {
	const onLink, autonomous = 0x80, 0x40
	mtu := []byte{5, 1, 0, 0, 0, 0, 5, 0}
	got := plan.HomePrefixes(advert(
		mtu,
		prefixOption("2001:db8:5:1::/64", onLink|autonomous, 7200, 1800),
		prefixOption("2000::/3", onLink|autonomous, 7200, 1800),
		prefixOption("::/0", onLink|autonomous, 7200, 1800),
		prefixOption("2001:db8::/32", onLink, 7200, 1800),
		prefixOption("2001:db8:5:2::/65", onLink|autonomous, 7200, 1800),
		prefixOption("2001:db8:5:3::/64", onLink, 7200, 1800),
		prefixOption("2001:db8:5:4::/64", onLink|autonomous, 1800, 7200),
		prefixOption("fe80::/64", onLink|autonomous, 7200, 1800),
		prefixOption("ff02::/64", onLink|autonomous, 7200, 1800),
		prefixOption("::/64", onLink|autonomous, 7200, 1800),
		prefixOption("fd00:160::/64", autonomous, 7200, 7200),
	))
	want := []plan.HomePrefix{
		{Prefix: pfx("2001:db8:5:1::/64"), OnLink: true, Valid: 7200, Preferred: 1800},
		{Prefix: pfx("fd00:160::/64"), Valid: 7200, Preferred: 7200},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestHomePrefixesIgnoresMalformedAdverts(t *testing.T) {
	good := prefixOption("2001:db8:5:1::/64", 0xc0, 7200, 1800)
	for name, bad := range map[string][]byte{
		"zero length": {3, 0, 0, 0, 0, 0, 0, 0}, "cut short": good[:24], "short prefix option": {3, 1, 64, 0xc0, 0, 0, 0, 1}, "one byte": {3},
	} {
		if got := plan.HomePrefixes(advert(good, bad)); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := plan.HomePrefixes([]byte{134, 0}); got != nil {
		t.Errorf("no header: %+v", got)
	}
}

func TestHomePrefixValidForIgnoresSuddenExpiry(t *testing.T) {
	const forever = 0xffffffff
	for _, c := range []struct{ advertised, remaining, want uint32 }{
		{1800, 0, 1800}, {0, 0, 0}, // no address yet
		{86400, 3600, 86400}, {forever, 3600, forever}, {3600, 1800, 3600},
		{0, 86400, 7200}, {60, forever, 7200}, // a sudden cut leaves two hours
		{0, 3600, 3600}, {60, 3600, 3600},
	} {
		if got := (plan.HomePrefix{Valid: c.advertised}).ValidFor(c.remaining); got != c.want {
			t.Errorf("advertised %d with %d left: %d, want %d", c.advertised, c.remaining, got, c.want)
		}
	}
}

func TestAdvertisedPrefixesAreThoseAnAddressCanComeFrom(t *testing.T) {
	got := plan.AdvertisedPrefixes(advert(
		prefixOption("2001:db8:5:1::/64", 0x80|0x40, 7200, 1800),
		prefixOption("2001:db8:5:2::/64", 0x80, 7200, 1800), // addresses by DHCPv6
		prefixOption("fd00:160::/64", 0x40, 0, 0),           // withdrawn
		prefixOption("2001:db8:5:3::/64", 0, 7200, 1800),    // neither on-link nor for addresses
		prefixOption("2001:db8:6::/56", 0x80, 7200, 1800),
		prefixOption("2001:db8:7::/112", 0x80, 7200, 1800),
		prefixOption("2001:db8::/32", 0x80, 7200, 1800),
		prefixOption("2000::/3", 0x80, 7200, 1800),
		prefixOption("fe80::/64", 0x80, 7200, 1800),
	))
	want := []plan.HomePrefix{
		{Prefix: pfx("2001:db8:5:1::/64"), OnLink: true, Valid: 7200, Preferred: 1800},
		{Prefix: pfx("2001:db8:5:2::/64"), OnLink: true, Valid: 7200, Preferred: 1800},
		{Prefix: pfx("fd00:160::/64")},
		{Prefix: pfx("2001:db8:6::/56"), OnLink: true, Valid: 7200, Preferred: 1800},
		{Prefix: pfx("2001:db8:7::/112"), OnLink: true, Valid: 7200, Preferred: 1800},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if got := plan.AdvertisedPrefixes(advert([]byte{3, 0})); got != nil {
		t.Errorf("malformed: %+v", got)
	}
}
