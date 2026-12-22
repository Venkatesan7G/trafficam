//go:build windows

package peek

// Temporary: finds out how Windows hands over IPv6 packets. Not for main.

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestProbeIPv6(t *testing.T) {
	if os.Getenv("TRAFFICAM_REQUIRE_ETW") == "" {
		t.Skip()
	}
	letReceive(t)
	defer t.Error("temporary: fail so that the log is printed")
	var data windows.WSAData
	windows.WSAStartup(0x202, &data)
	defer windows.WSACleanup()
	addrs := []netip.Addr{netip.IPv6Loopback()}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		as, _ := i.Addrs()
		t.Log(i.Name, i.Index, i.Flags, as)
		for _, a := range as {
			ip, _ := netip.AddrFromSlice(a.(*net.IPNet).IP)
			if ip.Is6() && !ip.Is4In6() && i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 {
				addrs = append(addrs, ip.WithZone(fmt.Sprint(i.Index)))
			}
		}
	}
	const mark = "hello over IPv6"
	for _, a := range addrs {
		for _, proto := range []int{41, 0, 17, 255} {
			for _, mode := range []uint32{0, 1, 3} {
				name := fmt.Sprintf("%v proto %d mode %d", a, proto, mode)
				s, err := windows.Socket(windows.AF_INET6, windows.SOCK_RAW, proto)
				if err != nil {
					t.Log(name, "socket", err)
					continue
				}
				sa := &windows.SockaddrInet6{Addr: a.As16()}
				fmt.Sscan(a.Zone(), &sa.ZoneId)
				if err := windows.Bind(s, sa); err != nil {
					t.Log(name, "bind", err)
					windows.Closesocket(s)
					continue
				}
				windows.SetsockoptInt(s, windows.SOL_SOCKET, soRcvTimeo, 200)
				var n uint32
				if mode != 0 {
					if err := windows.WSAIoctl(s, sioRcvAll, (*byte)(unsafe.Pointer(&mode)), 4, nil, 0, &n, nil, 0); err != nil {
						t.Log(name, "ioctl", err)
						windows.Closesocket(s)
						continue
					}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
				go func() {
					l, err := net.ListenPacket("udp6", "["+a.String()+"]:0")
					if err != nil {
						return
					}
					defer l.Close()
					for ctx.Err() == nil {
						l.WriteTo([]byte(mark), l.LocalAddr())
						l.WriteTo([]byte(mark+" out"), &net.UDPAddr{IP: net.ParseIP("ff02::1"), Port: 9999, Zone: a.Zone()})
						time.Sleep(100 * time.Millisecond)
					}
				}()
				total, marked := 0, 0
				var ex, other []byte
				rerr := readRaw(ctx, s, func(b []byte) {
					total++
					if bytes.Contains(b, []byte(mark)) {
						if marked++; ex == nil || bytes.Contains(b, []byte("out")) {
							ex = bytes.Clone(b)
						}
					} else {
						other = bytes.Clone(b[:min(len(b), 60)])
					}
				})
				cancel()
				windows.Closesocket(s)
				t.Logf("%s: total %d marked %d err %v\n  marked % x\n  other  % x", name, total, marked, rerr, ex, other)
			}
		}
	}
}
