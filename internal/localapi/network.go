package localapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/collector"
	"github.com/Venkatesan7G/trafficam/internal/peek"
	"github.com/Venkatesan7G/trafficam/internal/store"
)

const (
	networkPeriod = 24 * time.Hour
	maxNetHosts   = 40 // destinations listed per program, latest first
	// Rows reach the database up to two minutes after the traffic. Until
	// then a new connection comes from the collector directly.
	freshConns = 3 * time.Minute
)

// NetHost is one destination of one program.
type NetHost struct {
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	Dir      string    `json:"dir"`
	Conns    int64     `json:"conns"`
	BytesIn  int64     `json:"bin"`
	BytesOut int64     `json:"bout"`
	Last     time.Time `json:"last"`
}

// NetProgram is one program or service and what it did on the network.
type NetProgram struct {
	Key      string    `json:"key"`
	Name     string    `json:"name"`
	Path     string    `json:"path,omitempty"`
	Service  string    `json:"service,omitempty"`
	Conns    int64     `json:"conns"`
	BytesIn  int64     `json:"bin"`
	BytesOut int64     `json:"bout"`
	Last     time.Time `json:"last"`
	HostsAll int       `json:"hosts_all"` // may be more than len(Hosts)
	Hosts    []NetHost `json:"hosts"`
}

// NetworkReply is the reply to GET /v1/network.
type NetworkReply struct {
	Since    time.Time    `json:"since"`
	Programs []NetProgram `json:"programs"` // latest first
}

// Captured-text states.
const (
	TextOn          = "on"
	TextLocked      = "locked"      // an administrator has to allow it first
	TextUnavailable = "unavailable" // this watcher can't show text
)

// TextRequest is the body of POST /v1/text.
type TextRequest struct {
	Program string `json:"program,omitempty"` // NetProgram.Key; "" = all
}

// TextReply is the reply to POST /v1/text.
type TextReply struct {
	State    string         `json:"state"`
	Until    time.Time      `json:"until,omitzero"` // when the permission runs out
	Messages []peek.Message `json:"messages"`
}

// NetworkStore is the part of store.Store the network page needs.
type NetworkStore interface {
	NetworkSince(since time.Time) ([]store.NetUse, error)
}

// Network enables the network page.
type Network struct {
	Store  NetworkStore
	Owners *peek.Owners // connections noticed just now; may be nil
	// Viewer and Permit enable captured text; nil Viewer = unavailable.
	Viewer *peek.Viewer
	Permit peek.Permit
}

func (s *Server) registerNetwork(m *http.ServeMux) {
	m.HandleFunc("GET /v1/network", s.network)
	m.HandleFunc("POST /v1/text", s.text)
	m.HandleFunc("POST /v1/text/stop", s.textStop)
}

func (s *Server) network(w http.ResponseWriter, _ *http.Request) {
	if s.Network == nil {
		writeJSON(w, NetworkReply{Programs: []NetProgram{}})
		return
	}
	now := time.Now().UTC()
	since := now.Add(-networkPeriod)
	use, err := s.Network.Store.NetworkSince(since)
	if err != nil {
		s.fail(w, err)
		return
	}
	var fresh []collector.Conn
	if s.Network.Owners != nil {
		fresh = s.Network.Owners.Since(now.Add(-freshConns))
	}
	writeJSON(w, NetworkReply{Since: since, Programs: groupPrograms(use, fresh, now)})
}

func groupPrograms(use []store.NetUse, fresh []collector.Conn, now time.Time) []NetProgram {
	type hostKey struct{ prog, host, dir string }
	progs := map[string]*NetProgram{}
	known := map[hostKey]bool{}
	add := func(u store.NetUse) {
		p := progs[u.Key]
		if p == nil {
			p = &NetProgram{Key: u.Key, Name: u.Name, Path: u.Path, Service: u.Service}
			progs[u.Key] = p
		}
		known[hostKey{u.Key, u.Host, u.Dir}] = true
		p.Conns += u.Conns
		p.BytesIn += u.BytesIn
		p.BytesOut += u.BytesOut
		if u.Last.After(p.Last) {
			p.Last = u.Last
		}
		p.Hosts = append(p.Hosts, NetHost{Host: u.Host, Port: u.Port, Dir: u.Dir, Conns: u.Conns, BytesIn: u.BytesIn, BytesOut: u.BytesOut, Last: u.Last})
	}
	for _, u := range use {
		add(u)
	}
	for _, c := range fresh {
		host := c.DNSName
		if host == "" {
			host = c.Remote.Addr().String()
		}
		if c.Remote.Port() == 53 || known[hostKey{c.Program.Key(), host, string(c.Dir)}] {
			continue
		}
		add(store.NetUse{Key: c.Program.Key(), Name: c.Program.Name, Path: c.Program.Path, Service: c.Program.Service,
			Host: host, Dir: string(c.Dir), Port: int(c.Remote.Port()), Conns: 1, Last: now})
	}
	out := make([]NetProgram, 0, len(progs))
	for _, p := range progs {
		sort.Slice(p.Hosts, func(i, j int) bool {
			a, b := p.Hosts[i], p.Hosts[j]
			if !a.Last.Equal(b.Last) {
				return a.Last.After(b.Last)
			}
			return a.Host < b.Host
		})
		p.HostsAll = len(p.Hosts)
		p.Hosts = p.Hosts[:min(len(p.Hosts), maxNetHosts)]
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// text returns captured text, and keeps capturing it while it is being asked
// for. It works only while an administrator's permission lasts, because the
// desktop user (and any program running as them) could otherwise read what
// other programs send without encryption.
func (s *Server) text(w http.ResponseWriter, r *http.Request) {
	var req TextRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	rep := TextReply{State: TextUnavailable, Messages: []peek.Message{}}
	if n := s.Network; n != nil && n.Viewer != nil {
		until, ok := n.Permit.Until(time.Now())
		if !ok {
			n.Viewer.Stop()
			rep.State = TextLocked
		} else {
			msgs, err := n.Viewer.Watch(req.Program)
			if err != nil {
				s.fail(w, err)
				return
			}
			rep.State, rep.Until, rep.Messages = TextOn, until, msgs
		}
	}
	writeJSON(w, rep)
}

// textStop stops capturing text and gives the permission back. Anyone on the
// desktop may do that: it only makes trafficam see less of the contents.
func (s *Server) textStop(w http.ResponseWriter, _ *http.Request) {
	if n := s.Network; n != nil && n.Viewer != nil {
		n.Viewer.Stop()
		if err := n.Permit.Revoke(); err != nil {
			s.fail(w, err)
			return
		}
	}
	writeJSON(w, struct{}{})
}

// Network returns which programs used the network in the last 24 hours.
func (c *Client) Network(ctx context.Context) (NetworkReply, error) {
	var n NetworkReply
	return n, c.do(ctx, http.MethodGet, "/v1/network", nil, &n)
}

// Text returns captured text; call it every second or two to keep it coming.
func (c *Client) Text(ctx context.Context, r TextRequest) (TextReply, error) {
	var t TextReply
	return t, c.do(ctx, http.MethodPost, "/v1/text", r, &t)
}

// TextStop stops capturing text and gives the permission back.
func (c *Client) TextStop(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/text/stop", nil, nil)
}
