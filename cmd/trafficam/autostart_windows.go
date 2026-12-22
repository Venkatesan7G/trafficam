//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

const (
	runKey   = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValue = "trafficam-agent"
	// Where Windows notes the programs turned off in Settings > Apps > Startup.
	approvedKey = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
)

// turnedOffInWindows reports whether the user (or an administrator) turned
// the agent off in Settings > Apps > Startup. Windows stores a few bytes, and
// an odd first byte means off.
func turnedOffInWindows(root registry.Key) bool {
	k, err := registry.OpenKey(root, approvedKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	b, _, err := k.GetBinaryValue(runValue)
	return err == nil && len(b) > 0 && b[0]&1 == 1
}

// startsForEveryone reports whether the installer set the agent to start for
// every user of this PC.
func startsForEveryone() bool { return hasRunValue(registry.LOCAL_MACHINE) }

func hasRunValue(root registry.Key) bool {
	k, err := registry.OpenKey(root, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue(runValue)
	return err == nil
}

// setAutostart turns starting at sign-in on or off for you, not for every
// user. The installer's entry for every user can't be removed without an
// administrator, so for that one the agent remembers your choice and exits
// right away at sign-in.
func setAutostart(on bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !on {
		if err := k.DeleteValue(runValue); err != nil && err != registry.ErrNotExist {
			return err
		}
		if startsForEveryone() {
			if err := changeSettings(func(s *settings) { s.NoLoginStart = true }); err != nil {
				return err
			}
		}
		fmt.Println("the trafficam agent will no longer start at sign-in")
		return nil
	}
	if err := changeSettings(func(s *settings) { s.NoLoginStart = false }); err != nil {
		return err
	}
	if a, err := registry.OpenKey(registry.CURRENT_USER, approvedKey, registry.SET_VALUE); err == nil {
		a.DeleteValue(runValue) // undo "off" in Settings > Apps > Startup
		a.Close()
	}
	if turnedOffInWindows(registry.LOCAL_MACHINE) {
		return fmt.Errorf("trafficam is turned off in Windows Settings > Apps > Startup; turn it on there")
	}
	if startsForEveryone() {
		fmt.Println("the trafficam agent will start at sign-in")
		return nil
	}
	exe := windowedExe() // no console window at sign-in
	if exe == "" {
		if exe, err = os.Executable(); err != nil {
			return err
		}
	}
	if err := k.SetStringValue(runValue, `"`+exe+`" agent -login`); err != nil {
		return err
	}
	fmt.Println("the trafficam agent will start at sign-in")
	return nil
}

func autostartEnabled() (bool, error) {
	off := loadSettings().NoLoginStart || turnedOffInWindows(registry.CURRENT_USER) || turnedOffInWindows(registry.LOCAL_MACHINE)
	return !off && (hasRunValue(registry.CURRENT_USER) || startsForEveryone()), nil
}

// openBrowser opens a local trafficam link in a window of its own, without
// tabs or an address bar, using Microsoft Edge (part of Windows 10 and 11).
// Without Edge it opens in the user's default browser.
func openBrowser(u string) error {
	for _, dir := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
		root := os.Getenv(dir)
		if root == "" {
			continue
		}
		edge := filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe")
		if _, err := os.Stat(edge); err != nil {
			continue
		}
		if exec.Command(edge, "--app="+u, "--window-size=760,600").Start() == nil {
			return nil
		}
	}
	return exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", u).Start()
}

const accessHint = "Run this as the signed-in user, not from another account."
