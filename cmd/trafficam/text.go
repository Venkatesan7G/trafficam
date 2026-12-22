package main

// "trafficam text on|off": allow the trafficam window to show captured text.
//
// Captured text can include other programs' unencrypted messages, so an
// administrator has to allow it, and the permission runs out after an hour.
// The window runs this command itself, with the system's own administrator
// prompt, when you press "Allow".

import (
	"flag"
	"fmt"
	"log/slog"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/collector"
	"github.com/Venkatesan7G/trafficam/internal/localapi"
	"github.com/Venkatesan7G/trafficam/internal/peek"
	"github.com/Venkatesan7G/trafficam/internal/store"
)

const textUsage = "usage: trafficam text on|off [-data DIR]"

func textCommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf(textUsage)
	}
	fs := flag.NewFlagSet("text", flag.ExitOnError)
	data := fs.String("data", watcherDataDir(), "the watcher's data folder")
	fs.Parse(args[1:])
	p := peek.Permit{Dir: *data}
	switch args[0] {
	case "on":
		if err := p.Grant(time.Now()); err != nil {
			return fmt.Errorf("could not allow captured text (this needs an administrator): %w", err)
		}
		fmt.Printf("the trafficam window can show captured text for %.0f minutes\n", peek.PermitTime.Minutes())
		return nil
	case "off":
		if err := p.Revoke(); err != nil {
			return err
		}
		fmt.Println("the trafficam window can no longer show captured text")
		return nil
	}
	return fmt.Errorf(textUsage)
}

// newNetwork connects the collector to the network page. Captured text is
// offered only for real capture, not for demo or replayed traffic.
func newNetwork(st *store.Store, dir string, c collector.Collector, log *slog.Logger) *localapi.Network {
	n := &localapi.Network{Store: st, Owners: &peek.Owners{}, Permit: peek.Permit{Dir: dir}}
	if l, ok := c.(collector.ConnLister); ok {
		n.Owners.List = l.OpenConns
	}
	if r, ok := c.(collector.ConnReporter); ok {
		r.OnConn(n.Owners.Add)
		n.Viewer = &peek.Viewer{Owners: n.Owners, Log: log}
	}
	return n
}
