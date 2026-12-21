//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func showError(msg string) { fmt.Fprintln(os.Stderr, "error:", msg) }

// startAgent starts the agent in the background, detached from any terminal.
func startAgent() error {
	if os.Geteuid() == 0 {
		return errors.New("not starting the agent as root")
	}
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return errors.New("no desktop session")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "agent")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if p := launcherFile(); p != "" {
		os.MkdirAll(filepath.Dir(p), 0o700)
		if f, err := openLog(filepath.Join(filepath.Dir(p), "agent.log")); err == nil {
			defer f.Close()
			cmd.Stdout, cmd.Stderr = f, f
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// agentLock stays open for as long as the agent runs.
var agentLock *os.File

// onlyAgent reports whether this is this user's only agent. Two agents would
// show every notification twice. The kernel drops the lock when the process
// ends, however it ends.
func onlyAgent() bool {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		p := launcherFile()
		if p == "" {
			return true
		}
		dir = filepath.Dir(p)
		os.MkdirAll(dir, 0o700)
	}
	f, err := os.OpenFile(filepath.Join(dir, "trafficam-agent.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return true // better two agents than none
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return !errors.Is(err, unix.EWOULDBLOCK)
	}
	agentLock = f
	return true
}
