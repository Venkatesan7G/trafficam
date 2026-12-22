//go:build windows

package peek

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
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

// TestRawIPv6 checks IPv6 with traffic between this PC's own addresses,
// because CI machines have no IPv6 network.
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var mu sync.Mutex
	seen := map[string]bool{}
	var wg sync.WaitGroup
	for _, r := range rawSockets([]netip.Addr{netip.IPv6Loopback()}) {
		s, err := r.open()
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer windows.Closesocket(s)
			if err := r.read(ctx, s, func(p packet) {
				mu.Lock()
				defer mu.Unlock()
				seen[fmt.Sprintf("%s %v>%v %s", p.Proto, p.Src, p.Dst, p.Payload)] = true
			}); err != nil {
				t.Error(err)
			}
		}()
	}

	u, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp6", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, port, _ := net.SplitHostPort(u.LocalAddr().String())
	want := []string{
		fmt.Sprintf("udp %v>%v to self", u.LocalAddr(), u.LocalAddr()),
		fmt.Sprintf("udp [::1]:%s>[ff02::1]:9999 to all", port), // a destination that is not the socket's own address
		fmt.Sprintf("tcp %v>%v hello", c.LocalAddr(), c.RemoteAddr()),
	}
	missing := func() (m []string) {
		mu.Lock()
		defer mu.Unlock()
		for _, w := range want {
			if !seen[w] {
				m = append(m, w)
			}
		}
		return m
	}
	for ctx.Err() == nil && len(missing()) > 0 {
		u.WriteTo([]byte("to self"), u.LocalAddr())
		u.WriteTo([]byte("to all"), &net.UDPAddr{IP: net.ParseIP("ff02::1"), Port: 9999, Zone: "1"})
		c.Write([]byte("hello"))
		time.Sleep(100 * time.Millisecond)
	}
	if m := missing(); len(m) > 0 {
		t.Errorf("not seen: %q\nseen: %v", m, seen)
	}
	cancel()
	wg.Wait()
}
