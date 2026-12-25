// Package version holds the build version, set by the release workflow via -ldflags.
package version

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"
)

// Version is "dev" unless overridden at link time.
var Version = "dev"

// String returns the build version.
func String() string { return Version }

var semver = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$`)

// Bare is s as a semver without the leading "v"; anything else (such as "dev") becomes 0.0.0-dev.
func Bare(s string) string {
	if semver.MatchString(s) {
		return strings.TrimPrefix(s, "v")
	}
	return "0.0.0-dev"
}

// Valid reports whether s is a release or pre-release semver; dev builds are not.
func Valid(s string) bool { return semver.MatchString(s) }

// Compare orders two versions by semver precedence: a release outranks its pre-releases.
// Anything unparseable sorts as 0.0.0.
func Compare(a, b string) int {
	pa, pb := parse(a), parse(b)
	for i := range pa.core {
		if c := cmp.Compare(pa.core[i], pb.core[i]); c != 0 {
			return c
		}
	}
	return comparePre(pa.pre, pb.pre)
}

type parsed struct {
	core [3]int
	pre  []string
}

func parse(s string) parsed {
	var p parsed
	m := semver.FindStringSubmatch(s)
	if m == nil {
		return p
	}
	for i := range p.core {
		p.core[i], _ = strconv.Atoi(m[i+1])
	}
	if m[4] != "" {
		p.pre = strings.Split(m[4][1:], ".")
	}
	return p
}

// comparePre follows semver 11.4: no pre-release outranks any; numeric ids sort below alphanumeric.
func comparePre(a, b []string) int {
	if len(a) == 0 || len(b) == 0 {
		return cmp.Compare(len(b), len(a))
	}
	for i := 0; i < min(len(a), len(b)); i++ {
		x, xerr := strconv.Atoi(a[i])
		y, yerr := strconv.Atoi(b[i])
		var c int
		switch {
		case xerr == nil && yerr == nil:
			c = cmp.Compare(x, y)
		case xerr == nil:
			c = -1
		case yerr == nil:
			c = 1
		default:
			c = cmp.Compare(a[i], b[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}
