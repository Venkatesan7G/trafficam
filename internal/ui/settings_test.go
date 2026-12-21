package ui

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func signedIn(t *testing.T, s *Server) *http.Client {
	t.Helper()
	c := client()
	if r, err := c.Get(s.TicketURL()); err != nil || r.StatusCode != 200 {
		t.Fatalf("login: %v", err)
	}
	c.Timeout = 0 // the event stream stays open
	return c
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("never happened: " + what)
}

func TestSettings(t *testing.T) {
	cur := Settings{KeepRunning: true}
	s := &Server{Settings: func() (Settings, error) { return cur, nil }, SaveSettings: func(c SettingsChange) error {
		if c.KeepRunning != nil {
			cur.KeepRunning = *c.KeepRunning
		}
		if c.StartOnLogin != nil {
			cur.StartOnLogin = *c.StartOnLogin
		}
		return nil
	}}
	serve(t, s)
	u := "http://" + s.Addr() + "/api/settings"
	if r, _ := client().Get(u); r.StatusCode != http.StatusForbidden {
		t.Fatalf("settings without a session: %d", r.StatusCode)
	}
	c := signedIn(t, s)
	post := func(body string, header bool) int {
		req, _ := http.NewRequest("POST", u, strings.NewReader(body))
		if header {
			req.Header.Set("X-Trafficam", "1")
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if got := post(`{"keep_running":false}`, false); got != http.StatusForbidden || !cur.KeepRunning {
		t.Fatalf("another site could change a setting: %d", got)
	}
	if got := post(`{"surprise":1}`, true); got != http.StatusBadRequest {
		t.Fatalf("unknown setting: %d", got)
	}
	// Only the setting that was sent changes.
	if got := post(`{"start_on_login":true}`, true); got != 200 || !cur.StartOnLogin || !cur.KeepRunning {
		t.Fatalf("change: %d %+v", got, cur)
	}
}

func TestClosingTheLastWindow(t *testing.T) {
	closed := make(chan struct{}, 5)
	s := &Server{OnClosed: func() { closed <- struct{}{} }}
	stop := serve(t, s)
	c := signedIn(t, s)
	open := func() (*bufio.Reader, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+s.Addr()+"/api/events", nil)
		r, err := c.Do(req)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("events: %v", err)
		}
		return bufio.NewReader(r.Body), cancel
	}
	read := func(b *bufio.Reader, want string) {
		t.Helper()
		for {
			l, err := b.ReadString('\n')
			if err != nil {
				t.Fatalf("waiting for %q: %v", want, err)
			}
			if strings.TrimSpace(l) == want {
				return
			}
		}
	}
	b1, close1 := open()
	_, close2 := open()
	eventually(t, "two windows", func() bool { return s.OpenWindows() == 2 })
	s.Goto("alerts")
	read(b1, "event: goto")
	read(b1, "data: alerts")

	close1() // one is left: nothing happens
	eventually(t, "one window", func() bool { return s.OpenWindows() == 1 })
	close2() // a reload: gone, and back at once
	eventually(t, "no windows", func() bool { return s.OpenWindows() == 0 })
	b3, close3 := open()
	select {
	case <-closed:
		t.Fatal("a reload counted as closing")
	case <-time.After(closeGrace + 500*time.Millisecond):
	}
	close3()
	select {
	case <-closed:
	case <-time.After(closeGrace + 5*time.Second):
		t.Fatal("closing the last window was not noticed")
	}
	_ = b3

	// Quitting tells open windows, and does not count as the user closing them.
	b4, close4 := open()
	defer close4()
	eventually(t, "window open", func() bool { return s.OpenWindows() == 1 })
	stop()
	read(b4, "event: quit")
	select {
	case <-closed:
		t.Fatal("quitting counted as closing the window")
	case <-time.After(closeGrace + 500*time.Millisecond):
	}
}

func serve(t *testing.T, s *Server) (stop context.CancelFunc) {
	t.Helper()
	l, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx, l)
	return cancel
}
