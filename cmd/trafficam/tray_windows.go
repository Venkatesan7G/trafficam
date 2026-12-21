//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	icon "github.com/Venkatesan7G/trafficam/packaging/windows"
)

const (
	canControlRecording = true
	stopHint            = "To stop recording, right-click the icon by the clock and choose Stop recording until restart. Windows asks for an administrator."
	stillThereHint      = "Its icon is by the clock, perhaps behind the ^ arrow. Right-click it to quit, or change this in Settings."
)

func trayPossible() bool { return true }

func trayIcon() []byte { return icon.Icon }

// controlRecording starts or stops the watcher service. Windows shows its
// administrator prompt; an error means the user said no.
func controlRecording(start bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	action := "stop"
	if start {
		action = "start"
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(filepath.Join(filepath.Dir(exe), "trafficam.exe"))
	if err != nil {
		return err
	}
	args, _ := windows.UTF16PtrFromString("service " + action)
	return windows.ShellExecute(0, verb, file, args, nil, windows.SW_HIDE)
}

var (
	user32              = windows.NewLazySystemDLL("user32.dll")
	getWindowText       = user32.NewProc("GetWindowTextW")
	isIconic            = user32.NewProc("IsIconic")
	showWindow          = user32.NewProc("ShowWindow")
	setForegroundWindow = user32.NewProc("SetForegroundWindow")
)

// focusWindow brings the open trafficam window to the front. It finds it by
// its title, which is "trafficam" or "(3) trafficam" with unread alerts.
func focusWindow() bool {
	var found windows.HWND
	cb := windows.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
		var class, title [64]uint16
		if n, err := windows.GetClassName(h, &class[0], int32(len(class))); err != nil || !strings.HasPrefix(windows.UTF16ToString(class[:n]), "Chrome_WidgetWin") {
			return 1
		}
		getWindowText.Call(uintptr(h), uintptr(unsafe.Pointer(&title[0])), uintptr(len(title)))
		if !windows.IsWindowVisible(h) || !isWindowTitle(windows.UTF16ToString(title[:])) {
			return 1
		}
		found = h
		return 0 // stop looking
	})
	windows.EnumWindows(cb, nil) // also returns an error when we stop it early
	if found == 0 {
		return false
	}
	if r, _, _ := isIconic.Call(uintptr(found)); r != 0 {
		showWindow.Call(uintptr(found), windows.SW_RESTORE)
	}
	r, _, _ := setForegroundWindow.Call(uintptr(found))
	return r != 0
}
