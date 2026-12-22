//go:build !windows && !linux

package main

import (
	"errors"
	"fmt"
	"os"
)

func showError(msg string) { fmt.Fprintln(os.Stderr, "error:", msg) }

func startAgent() error { return errors.New("start it with: trafficam agent") }

func onlyAgent() bool { return true }

// focusWindow is only possible on Windows; elsewhere a new tab opens.
func focusWindow() bool { return false }
