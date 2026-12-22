package ui

// Settings, and the event stream that keeps an open window in touch with the
// agent. The agent uses the stream to know whether a window is open, to send
// an open window to another tab, and to close it when trafficam quits.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Settings are one user's choices for the desktop side. They do not change
// what the watcher service records.
type Settings struct {
	StartOnLogin bool   `json:"start_on_login"`
	KeepRunning  bool   `json:"keep_running"`        // when the window is closed
	StopHint     string `json:"stop_hint,omitempty"` // how to stop recording on this system
}

// SettingsChange holds only the settings to change.
type SettingsChange struct {
	StartOnLogin *bool `json:"start_on_login"`
	KeepRunning  *bool `json:"keep_running"`
}

// closeGrace is how long a window may be gone before it counts as closed.
// Reloading the page takes less.
const closeGrace = 3 * time.Second

func (s *Server) settingsHandlers(m *http.ServeMux) {
	reply := func(w http.ResponseWriter) {
		v, err := s.Settings()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	m.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		if !s.hasSession(r) {
			http.Error(w, "not signed in", http.StatusForbidden)
			return
		}
		reply(w)
	})
	m.HandleFunc("POST /api/settings", func(w http.ResponseWriter, r *http.Request) {
		if !s.hasSession(r) || !sameOriginPost(r, s.Addr()) {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		var c SettingsChange
		dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
		dec.DisallowUnknownFields()
		if dec.Decode(&c) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := s.SaveSettings(c); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		reply(w)
	})
}

// events is a server-sent event stream that stays open as long as the window.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	if !s.hasSession(r) {
		http.Error(w, "not signed in", http.StatusForbidden)
		return
	}
	rc := http.NewResponseController(w) // this one request has no time limit
	rc.SetReadDeadline(time.Time{})
	rc.SetWriteDeadline(time.Time{})
	ch := make(chan string, 8)
	s.mu.Lock()
	if s.quitting {
		s.mu.Unlock()
		http.Error(w, "trafficam is quitting", http.StatusServiceUnavailable)
		return
	}
	if s.windows == nil {
		s.windows = map[chan string]bool{}
	}
	s.windows[ch] = true
	s.opened++
	s.mu.Unlock()
	defer s.windowGone(ch)

	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprint(w, ": hello\n\n")
	rc.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		msg := ": still here\n\n"
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
		case msg = <-ch:
		}
		if _, err := io.WriteString(w, msg); err != nil || rc.Flush() != nil {
			return
		}
		if strings.HasPrefix(msg, "event: quit") {
			return
		}
	}
}

// windowGone runs when a window's stream ends. If no window is open a moment
// later, the user closed the last one.
func (s *Server) windowGone(ch chan string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.windows, ch)
	if len(s.windows) > 0 || s.quitting || s.OnClosed == nil {
		return
	}
	seen := s.opened
	time.AfterFunc(closeGrace, func() {
		s.mu.Lock()
		closed := s.opened == seen && !s.quitting
		s.mu.Unlock()
		if closed {
			s.OnClosed()
		}
	})
}

// OpenWindows is how many trafficam windows are open.
func (s *Server) OpenWindows() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.windows) }

// Goto sends open windows to a tab, such as "alerts".
func (s *Server) Goto(tab string) { s.send("goto", tab) }

// SettingsChanged tells open windows that a setting was changed elsewhere,
// such as in the tray menu.
func (s *Server) SettingsChanged() { s.send("settings", "") }

func (s *Server) send(event, data string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.windows {
		select {
		case ch <- "event: " + event + "\ndata: " + data + "\n\n":
		default: // a stuck window misses it; never wait for one
		}
	}
}

// closeWindows tells open windows that trafficam is quitting.
func (s *Server) closeWindows() {
	s.mu.Lock()
	s.quitting = true
	s.mu.Unlock()
	s.send("quit", "")
}
