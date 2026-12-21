//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// systemAutostart is installed by the .deb and .rpm packages and starts the
// agent for every user. A file with the same name in the user's own config
// folder replaces it, which is how one user turns it off.
var systemAutostart = "/etc/xdg/autostart/trafficam-agent.desktop"

// setAutostart turns starting the agent at login on or off for this user, by
// means of ~/.config/autostart/trafficam-agent.desktop, which every common
// Linux desktop reads.
func setAutostart(on bool) error {
	p := autostartPath()
	if p == "" {
		return fmt.Errorf("no config folder for this user")
	}
	_, err := os.Stat(systemAutostart)
	system := err == nil
	var body string
	switch {
	case !on && system:
		body = "[Desktop Entry]\nType=Application\nName=trafficam agent\nHidden=true\n"
	case on && !system:
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		// Desktop-entry quoting: wrap in double quotes, escape \ " ` $.
		q := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`).Replace(exe)
		body = "[Desktop Entry]\nType=Application\nName=trafficam agent\nComment=Shows trafficam network alerts\n" +
			"Exec=\"" + q + "\" agent\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
	}
	if body == "" { // the default is already what the user wants
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return err
		}
	}
	if on {
		fmt.Println("the trafficam agent will start at login")
	} else {
		fmt.Println("the trafficam agent will no longer start at login")
	}
	return nil
}

func autostartPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "autostart", "trafficam-agent.desktop")
}

func autostartEnabled() (bool, error) {
	b, err := os.ReadFile(autostartPath())
	if err == nil {
		return !strings.Contains(string(b), "\nHidden=true"), nil
	}
	if !os.IsNotExist(err) {
		return false, err
	}
	_, err = os.Stat(systemAutostart)
	return err == nil, nil
}

// openBrowser opens a local trafficam link in the user's browser.
func openBrowser(u string) error { return exec.Command("xdg-open", u).Start() }

const accessHint = "If it is running, add yourself to the trafficam group: sudo groupadd -f trafficam && sudo usermod -aG trafficam $USER"
