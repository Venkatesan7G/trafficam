package store

import (
	"strings"
	"time"
)

// NetUse is how much one program used one destination over a period.
type NetUse struct {
	Key, Name, Service string // Key is event.Program.Key()
	Path               string // "" if unknown
	Host, Dir          string
	Port               int // the port used most recently
	Conns              int64
	BytesIn, BytesOut  int64
	Last               time.Time
}

// NetworkSince adds up the stored rows per program, destination and
// direction. DNS lookups are left out: the connections that follow them are
// what counts as using the network.
func (s *Store) NetworkSince(since time.Time) ([]NetUse, error) {
	// With MAX(start), SQLite takes the other plain columns from that row.
	rows, err := s.db.Query(`SELECT prog_key, prog_name, prog_service, host, dir, port,
  SUM(flows), SUM(bytes_in), SUM(bytes_out), MAX(start)
FROM minutes WHERE start >= ? AND proto <> 'dns' GROUP BY prog_key, host, dir`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NetUse
	for rows.Next() {
		var u NetUse
		var last int64
		if err := rows.Scan(&u.Key, &u.Name, &u.Service, &u.Host, &u.Dir, &u.Port, &u.Conns, &u.BytesIn, &u.BytesOut, &last); err != nil {
			return nil, err
		}
		u.Last = time.Unix(last, 0).UTC()
		path := u.Key
		if u.Service != "" {
			path = strings.TrimSuffix(path, "|"+u.Service)
		}
		if path != u.Name {
			u.Path = path
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
