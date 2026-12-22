package localapi

import (
	"bytes"
	"context"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/collector"
	"github.com/Venkatesan7G/trafficam/internal/event"
	"github.com/Venkatesan7G/trafficam/internal/peek"
	"github.com/Venkatesan7G/trafficam/internal/store"
)

func TestNetworkGroupsPrograms(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"), bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC().Truncate(time.Minute)
	svc := event.Program{Name: "svchost.exe", Path: `C:\Windows\svchost.exe`, Service: "wuauserv"}
	row := func(p event.Program, proto event.Proto, host string, port uint16, ago time.Duration) store.Scored {
		return store.Scored{Minute: event.Minute{Start: now.Add(-ago), Program: p, Proto: proto, Dir: event.Outbound, Host: host, Port: port, Flows: 2, BytesIn: 100, BytesOut: 10}}
	}
	if err := st.Insert([]store.Scored{
		row(svc, event.TCP, "update.example", 80, 3*time.Hour),
		row(svc, event.TCP, "update.example", 443, time.Hour),
		row(svc, event.UDP, "time.example", 123, 2*time.Hour),
		row(svc, event.DNS, "lookup.example", 0, time.Hour),
		row(event.Program{Name: "old"}, event.TCP, "old.example", 443, 30*time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	o := &peek.Owners{}
	o.Add(collector.Conn{Proto: event.TCP, Dir: event.Outbound, Program: event.Program{Name: "curl"}, Remote: netip.MustParseAddrPort("192.0.2.1:443")})
	s := &Server{Store: st, Network: &Network{Store: st, Owners: o}}
	use, err := st.NetworkSince(now.Add(-networkPeriod))
	if err != nil {
		t.Fatal(err)
	}
	ps := groupPrograms(use, s.Network.Owners.Since(now.Add(-time.Hour)), time.Now())
	if len(ps) != 2 || ps[0].Name != "curl" || ps[0].Hosts[0].Host != "192.0.2.1" {
		t.Fatalf("%+v", ps)
	}
	p := ps[1]
	if p.Service != "wuauserv" || p.Path != svc.Path || p.Key != svc.Key() || p.BytesIn != 300 || p.Conns != 6 || p.HostsAll != 2 ||
		p.Hosts[0].Host != "update.example" || p.Hosts[0].Port != 443 || p.Hosts[0].BytesIn != 200 {
		t.Fatalf("%+v", p)
	}
}

func TestTextNeedsPermission(t *testing.T) {
	permit := peek.Permit{Dir: t.TempDir()}
	s := &Server{Network: &Network{Permit: permit, Viewer: &peek.Viewer{}}}
	ask := func(path string) string {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader("{}")))
		return w.Body.String()
	}
	if got := ask("/v1/text"); !strings.Contains(got, `"locked"`) {
		t.Fatal(got)
	}
	if err := permit.Grant(time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := ask("/v1/text"); !strings.Contains(got, `"on"`) || !strings.Contains(got, `"until"`) {
		t.Fatal(got)
	}
	ask("/v1/text/stop")
	if got := ask("/v1/text"); !strings.Contains(got, `"locked"`) {
		t.Fatal("stopping must give the permission back: " + got)
	}
	if got := func() string { s.Network.Viewer = nil; return ask("/v1/text") }(); !strings.Contains(got, `"unavailable"`) {
		t.Fatal(got)
	}
}

func TestTextOverTheSocketIsOffByDefault(t *testing.T) {
	c, _, _ := startServer(t)
	r, err := c.Text(context.Background(), TextRequest{})
	if err != nil || r.State != TextUnavailable {
		t.Fatalf("%+v %v", r, err)
	}
	if n, err := c.Network(context.Background()); err != nil || n.Programs == nil {
		t.Fatalf("%+v %v", n, err)
	}
}
