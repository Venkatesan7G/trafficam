package peek

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/collector"
	"github.com/Venkatesan7G/trafficam/internal/event"
)

// build makes a raw IP packet.
func build(proto event.Proto, src, dst, payload string) []byte {
	s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
	var l4 []byte
	num := byte(6)
	if proto == event.TCP {
		l4 = make([]byte, 20)
		l4[12] = 5 << 4
	} else {
		num, l4 = 17, make([]byte, 8)
	}
	binary.BigEndian.PutUint16(l4, s.Port())
	binary.BigEndian.PutUint16(l4[2:], d.Port())
	l4 = append(l4, payload...)
	if s.Addr().Is4() {
		h := make([]byte, 20)
		h[0], h[9] = 0x45, num
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(l4)))
		copy(h[12:], s.Addr().AsSlice())
		copy(h[16:], d.Addr().AsSlice())
		return append(h, l4...)
	}
	h := make([]byte, 40)
	h[0], h[6] = 0x60, num
	binary.BigEndian.PutUint16(h[4:], uint16(len(l4)))
	copy(h[8:], s.Addr().AsSlice())
	copy(h[24:], d.Addr().AsSlice())
	return append(h, l4...)
}

func TestParsePacket(t *testing.T) {
	for _, c := range []struct {
		proto    event.Proto
		src, dst string
	}{
		{event.TCP, "10.0.0.2:5000", "192.0.2.1:80"},
		{event.UDP, "10.0.0.2:5000", "192.0.2.1:53"},
		{event.TCP, "[2001:db8::2]:5000", "[2001:db8::1]:80"},
		{event.UDP, "[2001:db8::2]:5000", "[2001:db8::1]:443"},
	} {
		raw := append(build(c.proto, c.src, c.dst, "hello"), 0, 0, 0) // + Ethernet padding
		p, ok := parsePacket(raw)
		if !ok || p.Proto != c.proto || p.Src.String() != c.src || p.Dst.String() != c.dst || string(p.Payload) != "hello" {
			t.Errorf("%+v: got %+v %v", c, p, ok)
		}
		for i := range raw { // cut short anywhere: no panic
			parsePacket(raw[:i])
		}
	}
	if _, ok := parsePacket(build(event.TCP, "10.0.0.2:1", "10.0.0.3:2", "")); ok {
		t.Error("a bare acknowledgement has no contents")
	}
	frag := build(event.UDP, "10.0.0.2:1", "10.0.0.3:2", "x")
	frag[7] = 9
	if _, ok := parsePacket(frag); ok {
		t.Error("a later fragment has no ports")
	}
}

func FuzzParsePacket(f *testing.F) {
	f.Add(build(event.TCP, "10.0.0.2:5000", "192.0.2.1:80", "hello"))
	f.Add(build(event.UDP, "[2001:db8::2]:5000", "[2001:db8::1]:443", "hello"))
	f.Fuzz(func(t *testing.T, b []byte) { parsePacket(b) })
}

func TestClassifyAndRender(t *testing.T) {
	for _, c := range []struct {
		proto event.Proto
		port  uint16
		in    string
		kind  string
		text  string
	}{
		{event.TCP, 443, "\x16\x03\x01\x00\x05hi", KindHandshake, "·····hi"},
		{event.TCP, 443, "\x17\x03\x03\x00\x05\xc3\xa9!", KindEncrypted, "·······!"},
		{event.TCP, 443, "\x99\x88zz\x01\x02\x03", KindEncrypted, "··zz···"},
		{event.UDP, 443, "\xc0\x00\x00\x00\x01", KindEncrypted, "·····"},
		{event.UDP, 53, "\x00\x01\x07example", KindLookup, "···example"},
		{event.TCP, 80, "GET / HTTP/1.1\r\nHost: é\r\n", KindText, "GET / HTTP/1.1\nHost: é\n"},
		{event.TCP, 9999, "\x01\x02\x03\x04a", KindBinary, "····a"},
	} {
		k := classify(c.proto, 50000, c.port, []byte(c.in))
		if got := render([]byte(c.in), k); k != c.kind || got != c.text {
			t.Errorf("%q: %s %q, want %s %q", c.in, k, got, c.kind, c.text)
		}
	}
	// Characters that could rearrange or hide text on the page are not shown.
	if got := render([]byte("abcdefghijklmnopqrstuvwxyz\u202eabc\x1b[0m"), KindText); strings.ContainsAny(got, "\u202e\x1b") {
		t.Errorf("control characters kept: %q", got)
	}
}

func TestHideSecrets(t *testing.T) {
	for _, s := range []string{
		"GET /a?user=v&password=SECRET HTTP/1.1",
		"GET /a?access_token=SECRET&x=1",
		"Authorization: Bearer SECRET",
		"cookie: a=SECRET; b=SECRET",
		"Set-Cookie: sid=SECRET",
		"X-Api-Key: SECRET",
		`{"user":"v","password": "SECRET\"SECRET"}`,
		`{"refreshToken":"SECRET`, // cut off
		"USER v\nPASS SECRET",
		"a1 LOGIN v SECRET",
		"AUTH PLAIN SECRET",
	} {
		if got := hideSecrets(s); strings.Contains(got, "SECRET") || !strings.Contains(got, hidden) {
			t.Errorf("%q became %q", s, got)
		}
	}
	if s := "GET /passage?q=tokens HTTP/1.1\nHost: example.com"; hideSecrets(s) != s {
		t.Errorf("harmless text changed: %q", hideSecrets(s))
	}
}

func conn(name string, proto event.Proto, local, remote string) collector.Conn {
	return collector.Conn{Proto: proto, Program: event.Program{Name: name}, Local: netip.MustParseAddrPort(local), Remote: netip.MustParseAddrPort(remote)}
}

func TestOwners(t *testing.T) {
	ap := netip.MustParseAddrPort
	o := &Owners{maxConns: 100}
	o.Add(conn("curl", event.TCP, "10.0.0.2:5000", "192.0.2.1:80"))
	if c, ok := o.Find(event.TCP, ap("[::ffff:10.0.0.2]:5000"), ap("[::ffff:192.0.2.1]:80")); !ok || c.Program.Name != "curl" {
		t.Fatalf("exact: %+v %v", c, ok)
	}
	if _, ok := o.Find(event.TCP, ap("10.0.0.2:5001"), ap("192.0.2.1:80")); ok {
		t.Fatal("another local port is another connection")
	}
	// Local port not chosen yet: used while one program talks to the address,
	// never when it would be a guess.
	o.Add(conn("wget", event.TCP, "0.0.0.0:0", "192.0.2.9:80"))
	if c, ok := o.Find(event.TCP, ap("10.0.0.2:6000"), ap("192.0.2.9:80")); !ok || c.Program.Name != "wget" {
		t.Fatalf("no port: %+v %v", c, ok)
	}
	o.Add(conn("curl", event.TCP, "10.0.0.2:6001", "192.0.2.9:80"))
	if c, ok := o.Find(event.TCP, ap("10.0.0.2:6000"), ap("192.0.2.9:80")); ok {
		t.Fatalf("guessed %+v", c)
	}
	// Sockets that were open before the collector started.
	o.List = func() []collector.Conn {
		return []collector.Conn{conn("sshd", event.TCP, "10.0.0.2:22", "192.0.2.5:4000"),
			{Proto: event.UDP, Program: event.Program{Name: "avahi"}, Local: ap("0.0.0.0:5353")}}
	}
	if c, _ := o.Find(event.TCP, ap("10.0.0.2:22"), ap("192.0.2.5:4000")); c.Program.Name != "sshd" {
		t.Fatalf("listed: %+v", c)
	}
	if c, _ := o.Find(event.UDP, ap("10.0.0.2:5353"), ap("192.0.2.77:5353")); c.Program.Name != "avahi" {
		t.Fatalf("UDP without a remote address: %+v", c)
	}
	for i := range 1000 {
		o.Add(conn("many", event.UDP, fmt.Sprintf("10.0.0.2:%d", 1000+i), "192.0.2.1:9"))
	}
	if len(o.conns) > 100 {
		t.Fatalf("grew to %d", len(o.conns))
	}
}

// feed is a packetSource driven by the test.
type feed struct {
	in      chan []byte
	stopped chan struct{}
	err     error
}

func (f *feed) run(ctx context.Context, got func(packet, bool)) error {
	defer func() { f.stopped <- struct{}{} }()
	if f.err != nil {
		return f.err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case b := <-f.in:
			if p, ok := parsePacket(b); ok {
				got(p, p.Src.Addr() == netip.MustParseAddr("10.0.0.2"))
			}
		}
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

func TestViewer(t *testing.T) {
	f := &feed{in: make(chan []byte), stopped: make(chan struct{}, 10)}
	o := &Owners{}
	v := &Viewer{Owners: o, source: f.run, Idle: 400 * time.Millisecond}
	if m, err := v.Watch(""); err != nil || len(m) != 0 {
		t.Fatal(m, err)
	}
	f.in <- build(event.TCP, "10.0.0.2:5000", "192.0.2.1:80", "GET /one ")
	f.in <- build(event.TCP, "10.0.0.2:5000", "192.0.2.1:80", "HTTP/1.1\r\n"+strings.Repeat("x", 3000))
	f.in <- build(event.TCP, "192.0.2.1:80", "10.0.0.2:5000", "HTTP/1.1 200 OK")
	f.in <- build(event.UDP, "10.0.0.2:5001", "192.0.2.2:9", "other")
	var got []Message
	waitFor(t, "messages", func() bool { got, _ = v.Watch(""); return len(got) == 3 })
	if !strings.HasPrefix(got[0].Text, "GET /one HTTP/1.1\nxxx") || got[0].Bytes != 3019 || len(got[0].Text) > maxMessage ||
		got[0].Dir != event.Outbound || got[1].Dir != event.Inbound || got[0].Program != "" || got[0].Host != "192.0.2.1" {
		t.Fatalf("%+v", got)
	}
	// The owner may become known only after the first packets.
	c := conn("curl", event.TCP, "10.0.0.2:5000", "192.0.2.1:80")
	c.DNSName = "example.org"
	o.Add(c)
	if got, _ = v.Watch("curl"); len(got) != 2 || got[0].Program != "curl" || got[0].Host != "example.org" {
		t.Fatalf("%+v", got)
	}

	// Nobody asks any more: reading stops and everything is forgotten.
	select {
	case <-f.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("still reading")
	}
	waitFor(t, "forgetting", func() bool { v.mu.Lock(); defer v.mu.Unlock(); return v.conns == nil && v.cancel == nil })
	if got, _ = v.Watch(""); len(got) != 0 {
		t.Fatalf("kept %+v", got)
	}
	v.Stop()
	<-f.stopped
}

func TestViewerMemoryIsBounded(t *testing.T) {
	v := &Viewer{source: func(ctx context.Context, _ func(packet, bool)) error { <-ctx.Done(); return nil }}
	v.Watch("")
	defer v.Stop()
	for i := range 3 * maxConns {
		for range 2 * perConn {
			p, _ := parsePacket(build(event.UDP, fmt.Sprintf("10.0.0.2:%d", 1000+i), "192.0.2.2:9", strings.Repeat("x", 1400)))
			v.add(v.run, p, true, time.Now())
		}
	}
	if len(v.conns) > maxConns {
		t.Fatalf("%d connections", len(v.conns))
	}
	for _, c := range v.conns {
		if len(c.msgs) > perConn || len(c.msgs[0].data) > maxMessage {
			t.Fatalf("%d messages", len(c.msgs))
		}
	}
	if got, _ := v.Watch(""); len(got) != maxReply {
		t.Fatalf("reply of %d", len(got))
	}
}

func TestViewerReportsFailureOnceThenRetries(t *testing.T) {
	f := &feed{in: make(chan []byte), stopped: make(chan struct{}, 10), err: errors.New("no")}
	v := &Viewer{source: f.run}
	v.Watch("")
	<-f.stopped
	waitFor(t, "failure", func() bool { v.mu.Lock(); defer v.mu.Unlock(); return v.err != nil })
	if _, err := v.Watch(""); err == nil {
		t.Fatal("failure not reported")
	}
	if _, err := v.Watch(""); err != nil {
		t.Fatal("should try again")
	}
	v.Stop()
}

func TestPermit(t *testing.T) {
	p := Permit{Dir: t.TempDir()}
	now := time.Now()
	if _, ok := p.Until(now); ok {
		t.Fatal("allowed without asking")
	}
	if err := p.Grant(now); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.Until(now.Add(PermitTime - time.Minute)); !ok {
		t.Fatal("ran out early")
	}
	if _, ok := p.Until(now.Add(PermitTime + time.Second)); ok {
		t.Fatal("did not run out")
	}
	if _, ok := p.Until(now.Add(-24 * time.Hour)); ok {
		t.Fatal("clock turned back must not extend it")
	}
	if err := errors.Join(p.Revoke(), p.Revoke()); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.Until(now); ok {
		t.Fatal("revoked")
	}
	os.WriteFile(p.path(), []byte("junk"), 0o600)
	if _, ok := p.Until(now); ok {
		t.Fatal("junk accepted")
	}
}
