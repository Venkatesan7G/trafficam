//go:build windows

package peek

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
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

// TestRawIPv6 checks what Windows hands over for IPv6, using this PC's own
// address because CI machines have no IPv6 network.
func TestRawIPv6(t *testing.T) {
	if os.Getenv("TRAFFICAM_REQUIRE_ETW") == "" {
		t.Skip("set TRAFFICAM_REQUIRE_ETW=1 and run as administrator to read real packets")
	}
	letReceive(t)
	var data windows.WSAData
	if err := windows.WSAStartup(0x202, &data); err != nil {
		t.Fatal(err)
	}
	defer windows.WSACleanup()
	s, err := openRaw(netip.IPv6Loopback())
	if err != nil {
		t.Fatal(err)
	}
	defer windows.Closesocket(s)
	l, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("udp6", l.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			c.Write([]byte("hello over IPv6"))
			time.Sleep(200 * time.Millisecond)
		}
	}()
	found := false
	err = readRaw(ctx, s, func(b []byte) {
		if found || !bytes.Contains(b, []byte("hello over IPv6")) {
			return
		}
		p, ok := parsePacket(b)
		t.Logf("raw % x\nparsed %+v %v", b, p, ok)
		if ok && p.Src.String() == c.LocalAddr().String() && p.Dst.String() == c.RemoteAddr().String() {
			found = true
			cancel()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Error("the IPv6 packet was not seen, or came without its header")
	}
}
