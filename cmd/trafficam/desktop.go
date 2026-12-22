package main

// The desktop side of the agent: opening the trafficam window, what happens
// when it is closed, and quitting. The icon by the clock is in tray.go.

import (
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/notify"
	"github.com/Venkatesan7G/trafficam/internal/ui"
)

type desktop struct {
	win   *ui.Server
	desk  notify.Desktop
	addrs []string // of the watcher service
	log   *slog.Logger
	logTo io.Writer
	quit  func() // ends the agent

	settingsChanged chan struct{} // a setting was changed in the window

	openMu   sync.Mutex
	openedAt time.Time
}

func newDesktop(win *ui.Server, desk notify.Desktop, addrs []string, log *slog.Logger, logTo io.Writer, quit func()) *desktop {
	d := &desktop{win: win, desk: desk, addrs: addrs, log: log, logTo: logTo, quit: quit,
		settingsChanged: make(chan struct{}, 1)}
	win.OnClosed = d.closed
	win.SaveSettings = func(c ui.SettingsChange) error {
		defer func() {
			select {
			case d.settingsChanged <- struct{}{}:
			default:
			}
		}()
		return saveSettings(c)
	}
	return d
}

// openWindow brings the open window to the front, or opens one. tab is the
// page to show, or "" for whatever is there.
func (d *desktop) openWindow(tab string) {
	d.openMu.Lock()
	defer d.openMu.Unlock()
	if d.win.OpenWindows() > 0 {
		if tab != "" {
			d.win.Goto(tab)
		}
		if focusWindow() {
			return
		}
	} else if time.Since(d.openedAt) < 3*time.Second {
		return // a double click: the first click's window is still starting
	}
	d.openedAt = time.Now()
	u := d.win.TicketURL()
	if u == "" {
		d.note("The trafficam window is unavailable", "Quit trafficam and open it again.")
		return
	}
	if tab != "" {
		u += "#" + tab
	}
	if err := openBrowser(u); err != nil {
		d.log.Error("opening the window", "err", err)
	}
}

// closed runs when the user has closed the window.
func (d *desktop) closed() {
	s := loadSettings()
	if s.QuitOnClose {
		d.log.Info("the window was closed; quitting, as set in Settings")
		d.quit()
		return
	}
	if !s.ToldStillThere { // say it once, not every time
		if err := changeSettings(func(s *settings) { s.ToldStillThere = true }); err == nil {
			d.note("trafficam is still running", stillThereHint)
		}
	}
}

func (d *desktop) note(title, body string) {
	if err := d.desk.Show(notify.Note{Title: title, Body: body}); err != nil {
		d.log.Error("could not show a notification", "title", title, "err", err)
	}
}
