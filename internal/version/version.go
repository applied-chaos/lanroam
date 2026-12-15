// Package version holds the build version, set by the release workflow via -ldflags.
package version

// Version is "dev" unless overridden at link time.
var Version = "dev"

// String returns the build version.
func String() string { return Version }
