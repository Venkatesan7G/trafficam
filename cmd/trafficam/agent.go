package main

// "trafficam agent" runs in your desktop session (not as admin) and shows
// trafficam's alerts as desktop notifications. The watcher service runs as
// root / SYSTEM and cannot draw on your desktop itself, so it hands alerts to
// the agent over a local, OS-protected socket (Linux) or pipe (Windows).
//
//	trafficam agent                 run until you log out
//	trafficam agent -test           show one test notification and exit
//	trafficam agent -autostart on   start the agent every time you log in (off to undo)
//	trafficam status                print the watcher's status
//	trafficam ui                    open the trafficam window (overview, alerts, lists, self-check)
//	trafficam check                 check that everything is installed and working
//
// On Linux your user must be in the "trafficam" group to read alerts from a
// watcher running as root. The packages take care of that; otherwise:
// sudo groupadd -f trafficam && sudo usermod -aG trafficam $USER. On Windows any logged-in user can.

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/agent"
	"github.com/Venkatesan7G/trafficam/internal/localapi"
	"github.com/Venkatesan7G/trafficam/internal/notify"
)

func apiAddrs(flagVal string) []string {
	if flagVal != "" {
		return strings.Split(flagVal, ",")
	}
	return localapi.CandidateAddrs(defaultDataDir())
}

func agentCommand(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	api := fs.String("api", "", "address of the watcher's local API (default: the usual places)")
	test := fs.Bool("test", false, "show one test notification and exit")
	auto := fs.String("autostart", "", "on: start the agent when you log in; off: stop doing that")
	login := fs.Bool("login", false, "started by the login; exits if you turned Start on login off")
	fs.Parse(args)

	desk := notify.New()
	switch {
	case *test:
		if err := desk.Check(); err != nil {
			return err
		}
		if err := desk.Show(notify.Note{Title: "trafficam test notification",
			Body: "If you can read this, trafficam can reach you."}); err != nil {
			return err
		}
		fmt.Println("sent a test notification using", desk.Name())
		return nil
	case *auto != "":
		return setAutostart(*auto == "on")
	case *login && loadSettings().NoLoginStart:
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if !onlyAgent() {
		fmt.Println("the trafficam agent is already running")
		return nil
	}
	logTo := agentLog()
	log := slog.New(slog.NewTextHandler(logTo, nil))
	if err := desk.Check(); err != nil {
		log.Warn("desktop notifications may not work", "err", err)
	}
	addrs := apiAddrs(*api)

	// The trafficam window, served on 127.0.0.1 while the agent runs.
	// Clicking a notification opens it. If it can't start, notifications
	// still work.
	win := newWindow(addrs, desk, true, log)
	d := newDesktop(win, desk, addrs, log, logTo, stop)
	var windowURL func() string
	served := make(chan struct{}) // closed once open windows know we have quit
	if l, err := win.Listen(); err != nil {
		log.Warn("the trafficam window is unavailable", "err", err)
		close(served)
	} else {
		writeLauncher(win)
		defer removeLauncher(win)
		go func() {
			defer close(served)
			if err := win.Serve(ctx, l); err != nil {
				log.Error("trafficam window stopped", "err", err)
			}
		}()
		windowURL = win.TicketURL
	}
	log.Info("trafficam agent started", "notifications", desk.Name())
	go agent.New(agent.Config{Connect: agent.ConnectAny(addrs), Desktop: desk, Log: log, WindowURL: windowURL}).Run(ctx)
	d.runTray(ctx)
	stop()
	<-served
	log.Info("trafficam agent stopped")
	return nil
}

// agentLog is where the agent writes its log: the terminal, or agent.log in
// the user's own trafficam folder for trafficamw.exe, which has no terminal.
func agentLog() io.Writer {
	p := launcherFile()
	if windowed == "" || p == "" {
		return os.Stderr
	}
	p = filepath.Join(filepath.Dir(p), "agent.log")
	os.MkdirAll(filepath.Dir(p), 0o700)
	f, err := openLog(p)
	if err != nil {
		return io.Discard
	}
	return f
}

// openLog opens a log file for appending. A log over 5 MB is first moved to
// <name>.old, replacing the previous one, so logs can't fill the disk.
func openLog(path string) (*os.File, error) {
	if st, err := os.Stat(path); err == nil && st.Size() > 5<<20 {
		os.Rename(path, path+".old")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

func statusCommand(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	api := fs.String("api", "", "address of the watcher's local API (default: the usual places)")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := agent.ConnectAny(apiAddrs(*api))(ctx)
	if err != nil {
		return fmt.Errorf("the trafficam service is not reachable (is it running, and on Linux are you in the %q group?): %w", "trafficam", err)
	}
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("Stage:      %s (day %d, %.0f%% of the way to Guarding", st.Ramp.Stage, st.Ramp.Day, st.Ramp.Percent)
	if st.Ramp.NextName != "" {
		fmt.Printf("; %s starts in %d day(s)", st.Ramp.NextName, st.Ramp.NextIn)
	}
	fmt.Println(")")
	fmt.Printf("Capture:    %s, %d flows since %s", st.Collector, st.Flows, st.Started.Local().Format("Jan 2 15:04"))
	if !st.LastFlow.IsZero() {
		fmt.Printf(", last one %s ago", time.Since(st.LastFlow).Round(time.Second))
	}
	fmt.Println()
	fmt.Printf("Alerts:     %d unread\n", st.Unread)
	if st.Dropped+st.Panics > 0 {
		fmt.Printf("Problems:   %d flows dropped, %d recovered crashes, %d restarts\n", st.Dropped, st.Panics, st.Restarts)
	}
	if st.Tamper != "" {
		fmt.Printf("\n!! TAMPER ALERT !!\n%s\n", st.Tamper)
	}
	return nil
}
