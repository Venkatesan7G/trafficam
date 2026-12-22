// Package collector defines how traffic observations enter trafficam.
//
// THIS INTERFACE IS THE STABLE CONTRACT between the shared core and the
// platform-specific capture code:
//
//	Linux:   eBPF (separate thread)  -> implements Collector
//	Windows: ETW  (separate thread)  -> implements Collector
//	Testing: Replay / Synthetic      -> implemented in this package
//
// Rules every collector must follow:
//
//  1. PASSIVE ONLY. Observe, never alter, delay, block or redirect traffic.
//     No drivers, no packet-filter hooks, no proxies.
//  2. emit() never blocks. The core drops flows when overloaded rather than
//     slowing the collector down, so capture can never stall networking.
//  3. Run returns when ctx is cancelled (nil error) or on an unrecoverable
//     failure (non-nil error). The service restarts it with backoff.
//  4. Fill Flow.V with event.SchemaVersion and Flow.Time with the real event
//     time. Everything else is best effort.
package collector

import (
	"context"
	"net/netip"

	"github.com/Venkatesan7G/trafficam/internal/event"
)

// Collector produces Flows until its context is cancelled.
type Collector interface {
	// Name is a short label for logs, e.g. "linux-ebpf".
	Name() string
	// Run captures traffic and calls emit for every flow observed.
	// It blocks until ctx is done or a fatal error occurs.
	Run(ctx context.Context, emit func(event.Flow)) error
}

// Conn is one connection a collector has just noticed and who owns it. It is
// metadata only, like Flow, but it is reported the moment the connection is
// seen instead of when there are totals to report.
type Conn struct {
	Proto   event.Proto
	Dir     event.Direction
	Program event.Program
	Local   netip.AddrPort // the port may be 0 if the OS had not picked one yet
	Remote  netip.AddrPort
	DNSName string
}

// ConnReporter is optional. A Collector that has it reports each new
// connection to fn. Call OnConn before Run. fn is quick and never blocks.
type ConnReporter interface {
	OnConn(fn func(Conn))
}

// ConnLister is optional: a snapshot of the sockets open right now, for
// connections that were opened before the collector started.
type ConnLister interface {
	OpenConns() []Conn
}
