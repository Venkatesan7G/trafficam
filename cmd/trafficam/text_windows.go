//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func watcherDataDir() string { return defaultListsDir() }

// allowText shows Windows' administrator prompt (UAC) for "trafficam text on".
func allowText() error {
	exe := windowedExe() // no console window flashing up
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return err
		}
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	args, _ := windows.UTF16PtrFromString("text on")
	// ShellExecute returns only after the prompt is answered, so wait for it
	// in the background; the window notices when the permission is there.
	go func() {
		err := windows.ShellExecute(0, verb, file, args, nil, windows.SW_HIDE)
		if err != nil && !errors.Is(err, windows.ERROR_CANCELLED) {
			showError(fmt.Sprintf("Windows could not ask for administrator approval: %v", err))
		}
	}()
	return nil
}
