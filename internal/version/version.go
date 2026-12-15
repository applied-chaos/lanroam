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

// Compare orders the major.minor.patch of two versions, ignoring any pre-release suffix.
func Compare(a, b string) int {
	pa, pb := parts(a), parts(b)
	for i := range pa {
		if c := cmp.Compare(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	return 0
}

func parts(s string) [3]int {
	var p [3]int
	if m := semver.FindStringSubmatch(Bare(s)); m != nil {
		for i := range p {
			p[i], _ = strconv.Atoi(m[i+1])
		}
	}
	return p
}
