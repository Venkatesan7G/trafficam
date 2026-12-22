//go:build linux || windows

package peek

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Venkatesan7G/trafficam/internal/event"
)

// TestLiveSource reads this machine's real packets while it fetches a small
// unencrypted page, and checks that both directions are seen. It needs
// administrator rights and the internet, so it runs only when asked:
//
//	TRAFFICAM_REQUIRE_ETW=1 go test -v -run LiveSource ./internal/peek     (Windows, as CI does)
//	sudo TRAFFICAM_PEEK_TEST=1 go test -v -run LiveSource ./internal/peek  (Linux)
func TestLiveSource(t *testing.T) {
	if os.Getenv("TRAFFICAM_REQUIRE_ETW")+os.Getenv("TRAFFICAM_PEEK_TEST") == "" {
		t.Skip("set TRAFFICAM_PEEK_TEST=1 and run as administrator to read real packets")
	}
	if os.Getenv("TRAFFICAM_PEEK_TEST") == "" && os.PathSeparator == '/' {
		t.Skip("TRAFFICAM_REQUIRE_ETW is for Windows")
	}
	letReceive(t)
	var mu sync.Mutex
	var sent, received strings.Builder
	var local, remote netip.AddrPort
	packets, in, v6 := 0, 0, 0
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- systemSource(ctx, func(p packet, out bool) {
			mu.Lock()
			defer mu.Unlock()
			packets++
			if !out {
				in++
			}
			if p.Src.Addr().Is6() {
				v6++
			}
			l, r := p.Src, p.Dst
			if !out {
				l, r = r, l
			}
			if p.Proto != event.TCP || r.Port() != 80 || r.Addr() == netip.MustParseAddr("168.63.129.16") { // that address is Azure's own service on CI machines
				return
			}
			local, remote = l, r
			if out {
				sent.Write(p.Payload)
			} else {
				received.Write(p.Payload)
			}
		})
	}()
	time.Sleep(time.Second)
	select {
	case err := <-done:
		t.Fatalf("stopped at start: %v", err)
	default:
	}

	const url = "http://www.msftconnecttest.com/connecttest.txt"
	var dialed net.Addr
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, n, a)
		if err == nil {
			dialed = c.LocalAddr()
		}
		return c, err
	}}}
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("page from %v: %q", dialed, body)

	ok := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return strings.Contains(sent.String(), "GET /connecttest.txt") && strings.Contains(received.String(), string(body))
	}
	for end := time.Now().Add(10 * time.Second); !ok() && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("source: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("source did not stop")
	}
	mu.Lock()
	defer mu.Unlock()
	t.Logf("%d packets with contents (%d received, %d IPv6); %v <-> %v\nsent %q\nreceived %q", packets, in, v6, local, remote, sent.String(), received.String())
	if !strings.Contains(sent.String(), "GET /connecttest.txt") {
		t.Error("the request was not seen")
	}
	if !strings.Contains(received.String(), string(body)) {
		t.Error("the reply was not seen")
	}
}
