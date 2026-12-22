package peek

import (
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/collector"
	"github.com/Venkatesan7G/trafficam/internal/event"
)

// Owners remembers which program owns which connection, as reported by the
// collector. It holds addresses and program names only, never contents.
type Owners struct {
	// List returns the sockets open right now, for connections older than
	// the collector. Optional. Called at most every few seconds.
	List func() []collector.Conn

	mu       sync.Mutex
	conns    map[ownerKey]*ownerEntry
	scanned  time.Time
	maxConns int
}

type ownerKey struct {
	proto  event.Proto
	port   uint16 // local port
	remote netip.AddrPort
}

type ownerEntry struct {
	collector.Conn
	seen time.Time
}

const defaultMaxConns = 16384

// plain drops the parts of an address that differ between sources: the
// IPv4-in-IPv6 form and the network card name.
func plain(a netip.AddrPort) netip.AddrPort {
	if !a.IsValid() || a.Addr().IsUnspecified() {
		return netip.AddrPortFrom(netip.Addr{}, a.Port())
	}
	return netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port())
}

// Add records a connection. It never blocks for long, so a collector can
// call it directly.
func (o *Owners) Add(c collector.Conn) {
	if c.Program.Name == "" || !c.Remote.IsValid() {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.addLocked(c, time.Now())
}

func (o *Owners) addLocked(c collector.Conn, now time.Time) {
	c.Local, c.Remote = plain(c.Local), plain(c.Remote)
	if o.conns == nil {
		o.conns = map[ownerKey]*ownerEntry{}
	}
	limit := o.maxConns
	if limit <= 0 {
		limit = defaultMaxConns
	}
	k := ownerKey{c.Proto, c.Local.Port(), c.Remote}
	if _, known := o.conns[k]; !known && len(o.conns) >= limit {
		o.dropOldest(limit / 4)
	}
	o.conns[k] = &ownerEntry{c, now}
}

func (o *Owners) dropOldest(n int) {
	keys := make([]ownerKey, 0, len(o.conns))
	for k := range o.conns {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return o.conns[keys[i]].seen.Before(o.conns[keys[j]].seen) })
	for _, k := range keys[:min(n+1, len(keys))] {
		delete(o.conns, k)
	}
}

// Find says who owns a connection. ok is false if nobody is known (yet).
func (o *Owners) Find(proto event.Proto, local, remote netip.AddrPort) (collector.Conn, bool) {
	local, remote = plain(local), plain(remote)
	o.mu.Lock()
	defer o.mu.Unlock()
	if e := o.conns[ownerKey{proto, local.Port(), remote}]; e != nil {
		return e.Conn, true
	}
	if o.List != nil && time.Since(o.scanned) >= 3*time.Second {
		open := o.List()
		o.scanned = time.Now()
		for _, c := range open {
			c.Local, c.Remote = plain(c.Local), plain(c.Remote)
			if o.conns[ownerKey{c.Proto, c.Local.Port(), c.Remote}] == nil {
				o.addLocked(c, o.scanned)
			}
		}
		if e := o.conns[ownerKey{proto, local.Port(), remote}]; e != nil {
			return e.Conn, true
		}
	}
	// A UDP socket that talks to many addresses is listed without a remote one.
	if e := o.conns[ownerKey{proto, local.Port(), netip.AddrPort{}}]; e != nil && proto == event.UDP {
		return e.Conn, true
	}
	// The Linux collector hears about a new connection before its local port
	// is chosen (port 0). Use that report only if a single program has one
	// to this remote address, so text is never shown under a wrong name.
	if e := o.conns[ownerKey{proto, 0, remote}]; e != nil {
		for k, other := range o.conns {
			if k.proto == proto && k.remote == remote && other.Program.Key() != e.Program.Key() {
				return collector.Conn{}, false
			}
		}
		return e.Conn, true
	}
	return collector.Conn{}, false
}

// Since returns the connections first noticed after t.
func (o *Owners) Since(t time.Time) []collector.Conn {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []collector.Conn
	for _, e := range o.conns {
		if e.seen.After(t) && e.Remote.IsValid() {
			out = append(out, e.Conn)
		}
	}
	return out
}
