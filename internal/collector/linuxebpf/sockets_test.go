//go:build linux

package linuxebpf

import (
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/Venkatesan7G/trafficam/internal/event"
)

func TestOpenConnsFindsOurOwnSocket(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	local, remote := netip.MustParseAddrPort(c.LocalAddr().String()), netip.MustParseAddrPort(c.RemoteAddr().String())
	for _, o := range openConns("/proc") {
		if o.Proto == event.TCP && o.Local == local && o.Remote == remote {
			if o.Program.PID != os.Getpid() {
				t.Fatalf("wrong owner: %+v", o)
			}
			return
		}
	}
	t.Fatal("not found")
}
