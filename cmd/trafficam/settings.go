package main

// The user's own settings, in settings.json next to the agent's other files.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/Venkatesan7G/trafficam/internal/ui"
)

type settings struct {
	QuitOnClose    bool `json:"quit_on_close"`    // closing the window quits the agent
	NoLoginStart   bool `json:"no_login_start"`   // Windows: don't start, even though the installer starts it for everyone
	ToldStillThere bool `json:"told_still_there"` // the "still running" notification was shown
}

var settingsMu sync.Mutex

func settingsFile() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "trafficam", "settings.json")
}

func loadSettings() settings {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	return readSettings()
}

func readSettings() (s settings) {
	if b, err := os.ReadFile(settingsFile()); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func changeSettings(change func(*settings)) error {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	s := readSettings()
	change(&s)
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	p := settingsFile()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// currentSettings and saveSettings are what the Settings page uses.
func currentSettings() (ui.Settings, error) {
	on, err := autostartEnabled()
	return ui.Settings{StartOnLogin: on, KeepRunning: !loadSettings().QuitOnClose, StopHint: stopHint}, err
}

func saveSettings(c ui.SettingsChange) error {
	if c.StartOnLogin != nil {
		if err := setAutostart(*c.StartOnLogin); err != nil {
			return err
		}
	}
	if c.KeepRunning != nil {
		return changeSettings(func(s *settings) { s.QuitOnClose = !*c.KeepRunning })
	}
	return nil
}
