//go:build windows

package peek

import (
	"os"
	"testing"
)

// letReceive gives this test program the rule the installer gives the watcher.
func letReceive(t *testing.T) {
	t.Helper()
	const rule = "trafficam test"
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := AllowReceive(rule, exe); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := RemoveReceive(rule); err != nil {
			t.Error(err)
		}
	})
}
