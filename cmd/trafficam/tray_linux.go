//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/godbus/dbus/v5"

	icon "github.com/Venkatesan7G/trafficam/packaging/windows"
)

const (
	canControlRecording = false
	stopHint            = "To stop recording, run: sudo systemctl stop trafficam"
	stillThereHint      = "You will still get alerts. Open it again from your applications menu, or run: trafficam ui"
)

func trayPossible() bool {
	_, err := dbus.SessionBus()
	return err == nil
}

// trayIcon is the 48-pixel picture inside the .ico file, which is a PNG.
func trayIcon() []byte {
	b := icon.Icon
	n := int(binary.LittleEndian.Uint16(b[4:]))
	for i := 0; i < n; i++ {
		e := b[6+16*i:]
		size, at := binary.LittleEndian.Uint32(e[8:]), binary.LittleEndian.Uint32(e[12:])
		if img := b[at : at+size]; e[0] == 48 && bytes.HasPrefix(img, []byte("\x89PNG")) {
			return img
		}
	}
	return nil
}

func controlRecording(bool) error { return errors.New("use systemctl") }

// focusWindow is only possible on Windows; here a new browser tab opens.
func focusWindow() bool { return false }
