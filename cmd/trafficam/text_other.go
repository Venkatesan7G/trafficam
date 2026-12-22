//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
)

// packagedDataDir is where the packaged service (trafficam.service) keeps its data.
const packagedDataDir = "/var/lib/trafficam"

func watcherDataDir() string {
	if st, err := os.Stat(packagedDataDir); err == nil && st.IsDir() {
		return packagedDataDir
	}
	return defaultDataDir()
}

// allowText shows the desktop's administrator prompt for "trafficam text on".
func allowText() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	pk, err := exec.LookPath("pkexec")
	if err != nil {
		return errors.New("Run this in a terminal instead: sudo trafficam text on")
	}
	cmd := exec.Command(pk, exe, "text", "on")
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // the window notices when the permission is there
	return nil
}
