package modelscore

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/model"
)

// State is what the model is doing and what it has learned, for the Model
// page of the trafficam window. Everything in it is read from the live model.
type State struct {
	Stage      string `json:"stage"`      // collecting, ready, training or trained
	Parameters int    `json:"parameters"` // adjustable numbers in the network

	// Rows is how many per-minute records of the last 30 days are in memory.
	// Training leaves out the last 24 hours (they test the result), so only
	// Usable of them count towards Needed, the minimum for a first training.
	Rows   int `json:"rows"`
	Usable int `json:"usable"`
	Needed int `json:"needed"`

	TrainedAt    *time.Time `json:"trained_at,omitempty"`
	TrainedOn    int        `json:"trained_on"` // records in the last accepted training
	AlertsPerDay float64    `json:"alerts_per_day"`
	RunHour      int        `json:"run_hour"` // local hour of the nightly training

	TrainingSince *time.Time `json:"training_since,omitempty"`
	LastRun       *Run       `json:"last_run,omitempty"` // since the service started

	Programs     int            `json:"programs"` // programs with known destinations
	Destinations int            `json:"destinations"`
	Learned      []ProgramState `json:"learned"` // the busiest programs, at most maxLearned
}

// Run is how a training attempt ended.
type Run struct {
	At       time.Time `json:"at"`
	Seconds  float64   `json:"seconds"`
	Accepted bool      `json:"accepted"`
	TooFew   bool      `json:"too_few"` // not enough records yet, nothing was trained
	Reason   string    `json:"reason"`
}

// ProgramState is what is known about one program.
type ProgramState struct {
	Program      string   `json:"program"` // event.Program.Key: path or name, then "|service"
	Destinations int      `json:"destinations"`
	Recent       []string `json:"recent"`  // most recently used destinations
	Samples      int      `json:"samples"` // training records behind its own habits; 0 = none yet
}

const (
	maxLearned = 50
	maxRecent  = 6
)

// State returns a snapshot. It is safe to call while scoring or training.
func (s *Scorer) State() State {
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{Stage: "collecting", Parameters: model.ParamCount(), Needed: s.cfg.Nightly.Train.MinRecords,
		AlertsPerDay: s.m.Cfg.AlertsPerDay, RunHour: s.cfg.RunHour, LastRun: s.lastResult}
	held := now.Add(-time.Duration(s.cfg.Nightly.HoldoutHours) * time.Hour)
	for h, n := range s.hours {
		t := time.Unix(h*3600, 0)
		if now.Sub(t) > memory {
			continue
		}
		st.Rows += n
		if t.Before(held) {
			st.Usable += n
		}
	}
	switch {
	case !s.training.IsZero():
		t := s.training
		st.Stage, st.TrainingSince = "training", &t
	case s.m.Trained():
		st.Stage = "trained"
	case st.Usable >= st.Needed:
		st.Stage = "ready"
	}
	if s.m.Trained() {
		t := s.m.St.TrainedAt
		st.TrainedAt, st.TrainedOn = &t, s.m.St.Records
	}
	st.Learned, st.Programs, st.Destinations = s.tr.learned(func(prog string) int {
		c := s.m.St.Programs.Class(prog)
		if c == model.RareClass {
			return 0
		}
		if q := s.m.St.Quant[c]; q != nil && q.N >= s.m.Cfg.MinProgramN {
			return q.N
		}
		return 0
	})
	return st
}

// count notes how many records each hour had. Callers hold s.mu, except in New.
func (s *Scorer) count(start time.Time) {
	h := start.Unix() / 3600
	if _, ok := s.hours[h]; !ok { // a new hour: forget the ones out of the window
		for old := range s.hours {
			if h-old > int64(memory/time.Hour) {
				delete(s.hours, old)
			}
		}
	}
	s.hours[h]++
}

// learned lists programs with their destinations, most destinations first.
func (t *Tracker) learned(samples func(prog string) int) (top []ProgramState, programs, dests int) {
	type use struct {
		dest string
		last time.Time
	}
	by := map[string][]use{}
	for pd, last := range t.last {
		i := strings.LastIndex(pd, "|")
		by[pd[:i]] = append(by[pd[:i]], use{pd[i+1:], last})
	}
	top = make([]ProgramState, 0, len(by))
	for prog, u := range by {
		top = append(top, ProgramState{Program: prog, Destinations: len(u), Samples: samples(prog)})
	}
	slices.SortFunc(top, func(a, b ProgramState) int {
		return cmp.Or(cmp.Compare(b.Samples, a.Samples), cmp.Compare(b.Destinations, a.Destinations), cmp.Compare(a.Program, b.Program))
	})
	programs, dests = len(top), len(t.last)
	top = top[:min(len(top), maxLearned)]
	for i := range top {
		u := by[top[i].Program]
		slices.SortFunc(u, func(a, b use) int { return cmp.Or(b.last.Compare(a.last), cmp.Compare(a.dest, b.dest)) })
		for _, d := range u[:min(len(u), maxRecent)] {
			top[i].Recent = append(top[i].Recent, d.dest)
		}
	}
	return top, programs, dests
}
