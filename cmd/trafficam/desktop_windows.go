//go:build windows

package main

// Running without a console window.
//
// The Windows build has two programs made from the same code:
//
//	trafficam.exe    for the terminal and for the service
//	trafficamw.exe   for the desktop: the Start menu entry and the agent.
//	                 Windows opens no black console window for it.
//
// trafficamw.exe is built with: -ldflags "-H windowsgui -X main.windowed=yes"

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

const windowedName = "trafficamw.exe"

// showError tells the user about an error in a message box, because
// trafficamw.exe has no terminal to print to.
func showError(msg string) {
	text, err := windows.UTF16PtrFromString(msg)
	if err != nil {
		return
	}
	title, _ := windows.UTF16PtrFromString("trafficam")
	windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONERROR)
}

// windowedExe is the trafficamw.exe installed next to this program, or "".
func windowedExe() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	p := filepath.Join(filepath.Dir(exe), windowedName)
	if st, err := os.Stat(p); err != nil || st.IsDir() {
		return ""
	}
	return p
}

// startAgent starts the agent in the background, without a console.
func startAgent() error {
	exe := windowedExe()
	if exe == "" {
		return errors.New(windowedName + " is not next to this program")
	}
	if windowed == "" && windows.GetCurrentProcessToken().IsElevated() {
		// From an administrator terminal the agent would keep running with
		// administrator rights, which it does not need.
		return errors.New("not starting the agent from an administrator terminal")
	}
	cmd := exec.Command(exe, "agent")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// onlyAgent reports whether this is the only agent in this sign-in session.
// Two agents would show every notification twice. Windows releases the mutex
// when the process ends, however it ends.
func onlyAgent() bool {
	name, _ := windows.UTF16PtrFromString(`Local\trafficam-agent`)
	_, err := windows.CreateMutex(nil, false, name)
	return !errors.Is(err, windows.ERROR_ALREADY_EXISTS) && !errors.Is(err, windows.ERROR_ACCESS_DENIED)
}
