//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAutostartWithAndWithoutPackage(t *testing.T) {
	old := systemAutostart
	defer func() { systemAutostart = old }()
	for _, packaged := range []bool{false, true} {
		dir := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", dir)
		systemAutostart = filepath.Join(dir, "system.desktop")
		if packaged {
			if err := os.WriteFile(systemAutostart, []byte("[Desktop Entry]\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if on, err := autostartEnabled(); err != nil || on != packaged {
			t.Fatalf("packaged=%v: at first on=%v err=%v", packaged, on, err)
		}
		for _, want := range []bool{true, false, false, true, true} {
			if err := setAutostart(want); err != nil {
				t.Fatal(err)
			}
			if on, err := autostartEnabled(); err != nil || on != want {
				t.Fatalf("packaged=%v: set %v, got %v (%v)", packaged, want, on, err)
			}
		}
	}
}

func TestOnlyOneAgent(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	if !onlyAgent() {
		t.Fatal("the first agent was refused")
	}
	if first := agentLock; onlyAgent() {
		t.Fatal("a second agent was allowed")
	} else {
		first.Close()
	}
	if !onlyAgent() {
		t.Fatal("refused although the first agent is gone")
	}
	agentLock.Close()
}
