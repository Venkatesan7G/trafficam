//go:build windows

package peek

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// FirewallRule is the name of the rule that lets the watcher see received
// packets.
//
// Windows Firewall hides received packets from raw sockets unless a rule
// lets the program receive. The rule covers one program only, and the watcher
// opens no network ports, so it gives other computers nothing to connect to.
const FirewallRule = "trafficam captured text"

// AllowReceive adds the rule for exe, replacing an older one of that name.
// It needs administrator rights.
func AllowReceive(rule, exe string) error {
	exe, err := longPath(exe)
	if err != nil {
		return err
	}
	_ = RemoveReceive(rule) // netsh would otherwise add a second one
	return netsh("add", "rule", "name="+rule, "dir=in", "action=allow", "program="+exe, "enable=yes", "profile=any",
		"description=Lets the trafficam Network page show received traffic. trafficam opens no ports.")
}

// RemoveReceive removes the rule. It is an error if there is none.
func RemoveReceive(rule string) error { return netsh("delete", "rule", "name="+rule) }

// longPath undoes short names such as C:\PROGRA~1, which netsh refuses.
func longPath(p string) (string, error) {
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
	if err != nil {
		return "", fmt.Errorf("%s: %w", p, err)
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func netsh(args ...string) error {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(sys, "netsh.exe"), append([]string{"advfirewall", "firewall"}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
