// Package peek shows the user what programs are sending and receiving right
// now, as text. Most of it is encrypted and looks like noise; that is part of
// what the user gets to see.
//
// This is the only part of trafficam that looks inside packets, so it is
// built to do that as little as possible:
//
//   - It is off until an administrator allows it (see Permit), and the
//     permission runs out after an hour. Without that step any program
//     running as the user could read other programs' unencrypted traffic.
//   - It runs only while the trafficam window is asking for text. When the
//     window stops asking, reading stops within seconds and everything that
//     was read is forgotten.
//   - Contents stay in memory. They are never written to the database, the
//     log or any other file, and never reach the model.
//   - Only the first part of each message is kept, and only the latest few
//     messages of each connection.
//   - Common passwords and sign-in tokens are hidden before text leaves the
//     service (see hideSecrets).
//   - It is passive like the collectors: it receives copies of packets and
//     cannot change, delay or block them.
package peek

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/event"
)

const (
	maxMessage  = 1000 // bytes kept of each message
	perConn     = 8    // messages kept per connection
	maxConns    = 400  // connections with messages
	maxReply    = 60   // messages in one reply
	joinWithin  = 2 * time.Second
	defaultIdle = 8 * time.Second
)

// Message is one piece of captured traffic, ready to show.
type Message struct {
	ID      uint64          `json:"id"`
	Time    time.Time       `json:"t"`
	Key     string          `json:"key"` // Program.Key(), "" if the program is not known
	Program string          `json:"program"`
	Service string          `json:"service,omitempty"`
	Dir     event.Direction `json:"dir"` // out = sent by this PC
	Proto   event.Proto     `json:"proto"`
	Host    string          `json:"host"` // name if known, else address
	Port    uint16          `json:"port"`
	Kind    string          `json:"kind"`
	Bytes   int             `json:"bytes"` // full size; Text may be shorter
	Text    string          `json:"text"`
}

// packetSource reads copies of this PC's packets and calls got for each one
// until ctx ends. b is only valid during the call.
type packetSource func(ctx context.Context, got func(p packet, out bool)) error

// Viewer keeps the latest messages while someone is watching.
type Viewer struct {
	Owners *Owners
	Log    *slog.Logger
	Idle   time.Duration // [8s] stop this long after the last Watch

	source packetSource // default: this system's (source_*.go)

	mu      sync.Mutex
	conns   map[connID]*talk
	nextID  uint64
	cancel  context.CancelFunc // non-nil while reading
	run     int                // which run cancel belongs to
	lastAsk time.Time
	err     error // why the last run failed
}

type connID struct {
	proto         event.Proto
	local, remote netip.AddrPort
}

// talk is one connection's recent messages.
type talk struct {
	msgs []*raw
	last time.Time
	// The owner, once known.
	found              bool
	key, name, service string
	host               string
}

type raw struct {
	id    uint64
	at    time.Time
	last  time.Time
	out   bool
	kind  string
	bytes int
	data  []byte
}

// Watch returns the latest messages, oldest first, and keeps reading going.
// The first call starts it. program limits the reply to one Program.Key();
// "" means all.
func (v *Viewer) Watch(program string) ([]Message, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.lastAsk = time.Now()
	if v.cancel == nil {
		if v.err != nil {
			err := v.err
			v.err = nil // report it once; the next call tries again
			return nil, err
		}
		v.start()
	}
	return v.messages(program), nil
}

// Stop ends reading and forgets everything that was read.
func (v *Viewer) Stop() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.stopLocked()
	v.err = nil
}

func (v *Viewer) stopLocked() {
	if v.cancel != nil {
		v.cancel()
		v.cancel = nil
	}
	v.conns = nil
}

func (v *Viewer) idle() time.Duration {
	if v.Idle > 0 {
		return v.Idle
	}
	return defaultIdle
}

func (v *Viewer) start() {
	ctx, cancel := context.WithCancel(context.Background())
	v.cancel = cancel
	v.conns = map[connID]*talk{}
	v.run++
	run := v.run
	src := v.source
	if src == nil {
		src = systemSource
	}
	go func() {
		err := func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("reading packets panicked: %v\n%s", r, debug.Stack())
				}
			}()
			return src(ctx, func(p packet, out bool) { v.add(run, p, out, time.Now()) })
		}()
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.run != run || v.cancel == nil {
			return // stopped on purpose
		}
		if err == nil {
			err = fmt.Errorf("reading packets ended early")
		}
		if v.Log != nil {
			v.Log.Error("captured text", "err", err)
		}
		v.stopLocked()
		v.err = err
	}()
	go func() { // stop when nobody is watching
		tick := time.NewTicker(v.idle() / 4)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			v.mu.Lock()
			if v.run == run && time.Since(v.lastAsk) >= v.idle() {
				v.stopLocked()
			}
			v.mu.Unlock()
		}
	}()
}

// add files one packet. It runs on the reading goroutine, so it is quick.
func (v *Viewer) add(run int, p packet, out bool, now time.Time) {
	id := connID{p.Proto, p.Src, p.Dst}
	if !out {
		id.local, id.remote = p.Dst, p.Src
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.run != run || v.conns == nil {
		return
	}
	t := v.conns[id]
	if t == nil {
		if len(v.conns) >= maxConns {
			v.dropQuietest()
		}
		t = &talk{}
		v.conns[id] = t
	}
	t.last = now
	// Pieces of one message arrive as many packets: join what goes the same
	// way without a pause.
	if n := len(t.msgs); n > 0 && p.Proto == event.TCP {
		m := t.msgs[n-1]
		if m.out == out && now.Sub(m.last) < joinWithin {
			m.last = now
			m.bytes += len(p.Payload)
			m.data = append(m.data, p.Payload[:min(len(p.Payload), maxMessage-len(m.data))]...)
			return
		}
	}
	v.nextID++
	m := &raw{id: v.nextID, at: now, last: now, out: out, bytes: len(p.Payload),
		kind: classify(p.Proto, id.local.Port(), id.remote.Port(), p.Payload),
		data: append([]byte(nil), p.Payload[:min(len(p.Payload), maxMessage)]...)}
	if len(t.msgs) >= perConn {
		copy(t.msgs, t.msgs[1:])
		t.msgs = t.msgs[:perConn-1]
	}
	t.msgs = append(t.msgs, m)
}

func (v *Viewer) dropQuietest() {
	var quiet connID
	var at time.Time
	for id, t := range v.conns {
		if at.IsZero() || t.last.Before(at) {
			quiet, at = id, t.last
		}
	}
	delete(v.conns, quiet)
}

func (v *Viewer) messages(program string) []Message {
	type item struct {
		m  *raw
		t  *talk
		id connID
	}
	var items []item
	for id, t := range v.conns {
		// The owner is looked up here and not when the packet arrives, because
		// the collector can hear about a connection a moment after its first
		// packet.
		if !t.found && v.Owners != nil {
			if c, ok := v.Owners.Find(id.proto, id.local, id.remote); ok {
				t.found, t.key, t.name, t.service, t.host = true, c.Program.Key(), c.Program.Name, c.Program.Service, c.DNSName
			}
		}
		if program != "" && t.key != program {
			continue
		}
		for _, m := range t.msgs {
			items = append(items, item{m, t, id})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].m.id < items[j].m.id })
	if len(items) > maxReply {
		items = items[len(items)-maxReply:]
	}
	out := make([]Message, 0, len(items))
	for _, it := range items {
		dir := event.Inbound
		if it.m.out {
			dir = event.Outbound
		}
		host := it.t.host
		if host == "" {
			host = it.id.remote.Addr().String()
		}
		out = append(out, Message{ID: it.m.id, Time: it.m.at.UTC(), Key: it.t.key, Program: it.t.name, Service: it.t.service,
			Dir: dir, Proto: it.id.proto, Host: host, Port: it.id.remote.Port(), Kind: it.m.kind, Bytes: it.m.bytes,
			Text: render(it.m.data, it.m.kind)})
	}
	return out
}
