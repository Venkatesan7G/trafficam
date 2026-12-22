//go:build linux || windows

package main

// The icon next to the clock, and its menu. On Linux it needs a desktop that
// shows such icons (KDE, Xfce, Cinnamon, or GNOME with the AppIndicator
// extension); without one, the agent runs without an icon.

import (
	"context"
	"fmt"
	"log"
	"time"

	"fyne.io/systray"

	"github.com/Venkatesan7G/trafficam/internal/localapi"
	"github.com/Venkatesan7G/trafficam/internal/ui"
)

// runTray shows the icon until ctx ends or the user quits. It must be called
// from the main goroutine, because Windows ties the icon to one thread.
func (d *desktop) runTray(ctx context.Context) {
	if !trayPossible() {
		<-ctx.Done()
		return
	}
	log.SetOutput(d.logTo) // the tray library writes its errors here
	stop := context.AfterFunc(ctx, systray.Quit)
	defer stop()
	systray.Run(func() { d.trayMenu(ctx) }, d.quit)
}

func (d *desktop) trayMenu(ctx context.Context) {
	systray.SetIcon(trayIcon())
	systray.SetTooltip("trafficam")
	systray.SetOnTapped(func() { go d.openWindow("") }) // left click

	state := systray.AddMenuItem("Connecting…", "")
	state.Disable()
	systray.AddSeparator()
	open := systray.AddMenuItem("Open trafficam", "")
	alerts := systray.AddMenuItem("Alerts", "")
	systray.AddSeparator()
	login := systray.AddMenuItemCheckbox("Start on login", "", false)
	keep := systray.AddMenuItemCheckbox("Keep running when the window is closed", "", false)
	settingsPage := systray.AddMenuItem("Settings", "")
	systray.AddSeparator()
	record := systray.AddMenuItem("Stop recording until restart", "")
	if !canControlRecording {
		record.Hide()
	}
	quit := systray.AddMenuItem("Quit (recording continues)", "")

	var recording bool // only used by the loop below
	setCheck := func(m *systray.MenuItem, on bool) {
		if on {
			m.Check()
		} else {
			m.Uncheck()
		}
	}
	showSettings := func() {
		v, err := currentSettings()
		if err != nil {
			d.log.Warn("reading the settings", "err", err)
		}
		setCheck(login, v.StartOnLogin)
		setCheck(keep, v.KeepRunning)
	}
	shown := map[*systray.MenuItem]string{}
	setTitle := func(m *systray.MenuItem, t string) { // only on a change
		if shown[m] != t {
			shown[m] = t
			m.SetTitle(t)
		}
	}
	showStatus := func() {
		st, err := d.status(ctx)
		recording = err == nil
		line, alertsLine := "Not recording", "Alerts"
		if recording {
			line = "Recording · " + st.Ramp.Stage
			setTitle(record, "Stop recording until restart")
			setTitle(quit, "Quit (recording continues)")
		} else {
			setTitle(record, "Start recording")
			setTitle(quit, "Quit")
		}
		if st.Unread > 0 {
			alertsLine = fmt.Sprintf("Alerts (%d new)", st.Unread)
		}
		if shown[state] != line {
			systray.SetTooltip("trafficam: " + line)
		}
		setTitle(state, line)
		setTitle(alerts, alertsLine)
	}
	// change applies a setting from the menu and shows it everywhere.
	change := func(c ui.SettingsChange) {
		if err := saveSettings(c); err != nil {
			d.log.Error("changing a setting", "err", err)
			d.note("That setting could not be changed", err.Error())
		}
		showSettings()
		d.win.SettingsChanged()
	}

	showSettings()
	showStatus()
	// The library shows the menu only once this function has returned.
	go func() {
		poll := time.NewTicker(5 * time.Second)
		defer poll.Stop()
		recordDone := make(chan struct{}, 1)
		for {
			select {
			case <-ctx.Done():
				return
			case <-poll.C:
				showStatus()
			case <-d.settingsChanged:
				showSettings()
			case <-open.ClickedCh:
				go d.openWindow("")
			case <-alerts.ClickedCh:
				go d.openWindow("alerts")
			case <-settingsPage.ClickedCh:
				go d.openWindow("settings")
			case <-login.ClickedCh:
				on := !login.Checked()
				change(ui.SettingsChange{StartOnLogin: &on})
			case <-keep.ClickedCh:
				on := !keep.Checked()
				change(ui.SettingsChange{KeepRunning: &on})
			case <-record.ClickedCh:
				record.Disable()
				go func(start bool) {
					d.controlRecording(ctx, start)
					recordDone <- struct{}{}
				}(!recording)
			case <-recordDone:
				record.Enable()
				showStatus()
			case <-quit.ClickedCh:
				d.quit()
				return
			}
		}
	}()
}

func (d *desktop) status(ctx context.Context) (localapi.Status, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := localapi.Find(ctx, d.addrs)
	if err != nil {
		return localapi.Status{}, err
	}
	return c.Status(ctx)
}

// controlRecording starts or stops the watcher service, which needs an
// administrator's approval, and waits until it has happened.
func (d *desktop) controlRecording(ctx context.Context, start bool) {
	if err := controlRecording(start); err != nil {
		d.log.Info("recording was not changed", "err", err) // usually: the user said no
		return
	}
	for i := 0; i < 25 && ctx.Err() == nil; i++ {
		time.Sleep(time.Second)
		if _, err := d.status(ctx); (err == nil) == start {
			return
		}
	}
	if ctx.Err() == nil {
		d.note("Recording was not changed", "Open trafficam and look at Self-check to see what is wrong.")
	}
}
