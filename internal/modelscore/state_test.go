package modelscore

import (
	"context"
	"testing"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/event"
	"github.com/Venkatesan7G/trafficam/internal/store"
)

// A new install must say it is still collecting, also after a night on which
// there was too little to train on.
func TestStateBeforeEnoughRecords(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	row := func(ago time.Duration) store.Scored {
		return store.Scored{Minute: event.Minute{V: 1, Start: now.Add(-ago), Program: event.Program{Name: "app"}, Host: "a.example.com", Port: 443, Flows: 1}}
	}
	h := &fakeHistory{rows: []store.Scored{row(50 * time.Hour), row(49 * time.Hour), row(time.Hour)}}
	s, err := New(Config{History: h, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	st := s.State()
	if st.Stage != "collecting" || st.Rows != 3 || st.Usable != 2 || st.Needed != 10000 || st.LastRun != nil {
		t.Fatalf("new install: %+v", st)
	}
	if len(st.Learned) != 1 || st.Learned[0].Samples != 0 || st.Learned[0].Recent[0] != "example.com" {
		t.Fatalf("learned: %+v", st.Learned)
	}
	if _, err := s.TrainNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	st = s.State()
	if st.Stage != "collecting" || st.LastRun == nil || !st.LastRun.TooFew || st.LastRun.Accepted {
		t.Fatalf("after a night with too little: %+v %+v", st, st.LastRun)
	}
}

// A computer that is always off at night must still get its training.
func TestTrainingCatchesUp(t *testing.T) {
	at := func(day, hour, min int) time.Time { return time.Date(2026, 5, day, hour, min, 0, 0, time.Local) }
	s, err := New(Config{Now: func() time.Time { return at(10, 9, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name         string
		trained, run time.Time
		now, started time.Time
		want         bool
	}{
		{"at night", time.Time{}, at(9, 3, 5), at(10, 3, 5), at(9, 0, 0), true},
		{"twice in one night", time.Time{}, at(10, 3, 5), at(10, 3, 15), at(9, 0, 0), false},
		{"ran last night", time.Time{}, at(10, 3, 5), at(10, 15, 0), at(9, 0, 0), false},
		{"missed, just started", at(8, 9, 30), time.Time{}, at(10, 9, 10), at(10, 9, 0), false},
		{"missed, running a while", at(8, 9, 30), time.Time{}, at(10, 9, 30), at(10, 9, 0), true},
		{"restarted after last night's training", at(10, 3, 5), time.Time{}, at(10, 15, 0), at(10, 9, 0), false},
	} {
		s.m.St.TrainedAt, s.lastRun = c.trained, c.run
		if got := s.due(c.now, c.started); got != c.want {
			t.Errorf("%s: due = %v, want %v", c.name, got, c.want)
		}
	}
}
