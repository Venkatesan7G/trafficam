package peek

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// PermitTime is how long one permission lasts.
const PermitTime = time.Hour

// Permit is an administrator's permission to show captured text. It is a
// small file in the watcher's data folder, which only administrators (root on
// Linux) can write to, holding the time when the permission runs out.
type Permit struct{ Dir string }

func (p Permit) path() string { return filepath.Join(p.Dir, "text-allowed-until.txt") }

// Grant allows captured text for PermitTime from now.
func (p Permit) Grant(now time.Time) error {
	return os.WriteFile(p.path(), []byte(strconv.FormatInt(now.Add(PermitTime).Unix(), 10)+"\n"), 0o600)
}

// Revoke takes the permission back.
func (p Permit) Revoke() error {
	if err := os.Remove(p.path()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Until is when the permission runs out; ok is false if there is none now.
func (p Permit) Until(now time.Time) (until time.Time, ok bool) {
	b, err := os.ReadFile(p.path())
	if err != nil || len(b) > 64 {
		return time.Time{}, false
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	until = time.Unix(sec, 0).UTC()
	// A time too far ahead means the clock was changed: don't trust it.
	return until, now.Before(until) && until.Sub(now) <= PermitTime+time.Minute
}
