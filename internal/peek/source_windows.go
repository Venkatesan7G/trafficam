//go:build windows

package peek

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sioRcvAll       = 0x98000001 // SIO_RCVALL
	rcvAllIPLevel   = 3          // RCVALL_IPLEVEL: this PC's packets, without switching the network card to promiscuous mode
	soRcvTimeo      = 0x1006     // SO_RCVTIMEO
	recvTimeoutMsec = 300
)

// systemSource reads copies of packets from raw sockets, one for each
// address of this PC. This is a normal Windows feature for administrators
// (SIO_RCVALL); it needs no driver.
func systemSource(ctx context.Context, got func(p packet, out bool)) error {
	var data windows.WSAData
	if err := windows.WSAStartup(0x202, &data); err != nil {
		return err
	}
	defer windows.WSACleanup()

	mine := map[netip.Addr]bool{}
	var addrs []netip.Addr
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			mine[ip] = true
			if ip.IsLinkLocalUnicast() && ip.Is6() {
				ip = ip.WithZone(fmt.Sprint(i.Index))
			}
			addrs = append(addrs, ip)
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex // got is called from one goroutine at a time
	errc := make(chan error, len(addrs))
	var openErr error
	started := 0
	for _, a := range addrs {
		s, err := openRaw(a)
		if err != nil {
			openErr = errors.Join(openErr, fmt.Errorf("%s: %w", a, err))
			continue
		}
		started++
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer windows.Closesocket(s)
			errc <- readRaw(ctx, s, func(b []byte) {
				p, ok := parsePacket(b)
				if !ok {
					return
				}
				if out, ok := direction(p, mine); ok {
					mu.Lock()
					got(p, out)
					mu.Unlock()
				}
			})
		}()
	}
	if started == 0 {
		return fmt.Errorf("could not read packets on any network address: %w", openErr)
	}
	// One address can disappear (Wi-Fi off) while the others carry on.
	var last error
	for range started {
		if err := <-errc; err != nil {
			last = err
		}
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return last
}

func openRaw(a netip.Addr) (windows.Handle, error) {
	family, proto := windows.AF_INET, windows.IPPROTO_IP
	var sa windows.Sockaddr = &windows.SockaddrInet4{Addr: [4]byte(a.AsSlice()[:4])}
	if a.Is6() {
		family, proto = windows.AF_INET6, windows.IPPROTO_IPV6
		s6 := &windows.SockaddrInet6{Addr: a.As16()}
		fmt.Sscan(a.Zone(), &s6.ZoneId)
		sa = s6
	}
	s, err := windows.Socket(family, windows.SOCK_RAW, proto)
	if err != nil {
		return 0, fmt.Errorf("socket: %w", err)
	}
	fail := func(what string, err error) (windows.Handle, error) {
		windows.Closesocket(s)
		return 0, fmt.Errorf("%s: %w", what, err)
	}
	if err := windows.Bind(s, sa); err != nil {
		return fail("bind", err)
	}
	_ = windows.SetsockoptInt(s, windows.SOL_SOCKET, windows.SO_RCVBUF, 4<<20)
	if err := windows.SetsockoptInt(s, windows.SOL_SOCKET, soRcvTimeo, recvTimeoutMsec); err != nil {
		return fail("receive timeout", err)
	}
	mode := uint32(rcvAllIPLevel)
	var n uint32
	if err := windows.WSAIoctl(s, sioRcvAll, (*byte)(unsafe.Pointer(&mode)), 4, nil, 0, &n, nil, 0); err != nil {
		return fail("SIO_RCVALL", err)
	}
	return s, nil
}

func readRaw(ctx context.Context, s windows.Handle, got func([]byte)) error {
	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		n, _, err := windows.Recvfrom(s, buf, 0)
		if errors.Is(err, windows.WSAETIMEDOUT) || errors.Is(err, windows.WSAEMSGSIZE) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read packet: %w", err)
		}
		if n > 0 {
			got(buf[:n])
		}
	}
	return nil
}
