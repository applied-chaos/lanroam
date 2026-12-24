//go:build !windows

package main

import "os"

func osMain([]string) (handled bool, err error) { return false, nil }

func exitCode(error) int { return 1 }

func removeSocket(path string) { _ = os.Remove(path) }
