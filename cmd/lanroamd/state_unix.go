//go:build !windows && !darwin

package main

func stateDir() (string, error) { return getenv("LANROAM_STATE_DIR", "/var/lib/lanroam"), nil }
