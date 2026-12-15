package version

import (
	"strconv"
	"strings"
)

// Bare strips a leading "v" from a version.
func Bare(v string) string { return strings.TrimPrefix(v, "v") }

type semver struct {
	core [3]int
	pre  string
}

func parse(v string) (semver, bool) {
	v, _, _ = strings.Cut(Bare(v), "+")
	v, pre, _ := strings.Cut(v, "-")
	parts := strings.Split(v, ".")
	s := semver{pre: pre}
	if len(parts) != 3 {
		return s, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return s, false
		}
		s.core[i] = n
	}
	return s, true
}

// Compare orders two semantic versions as -1, 0 or 1. ok is false if either is not MAJOR.MINOR.PATCH, such as a "dev" build.
// Build metadata is ignored, and a pre-release sorts before its release; two pre-releases compare as strings.
func Compare(a, b string) (cmp int, ok bool) {
	x, okA := parse(a)
	y, okB := parse(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range x.core {
		if x.core[i] != y.core[i] {
			if x.core[i] < y.core[i] {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case x.pre == y.pre:
		return 0, true
	case x.pre == "":
		return 1, true
	case y.pre == "":
		return -1, true
	}
	return strings.Compare(x.pre, y.pre), true
}
