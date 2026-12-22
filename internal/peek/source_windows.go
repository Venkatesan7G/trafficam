//go:build windows

package peek

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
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
	errc := make(chan error, 2*len(addrs))
	var openErr error
	started := 0
	for _, r := range rawSockets(addrs) {
		s, err := r.open()
		if err != nil {
			openErr = errors.Join(openErr, fmt.Errorf("%s: %w", r.addr, err))
			continue
		}
		started++
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer windows.Closesocket(s)
			errc <- r.read(ctx, s, func(p packet) {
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

// rawSocket is one raw socket to open. Windows hands over IPv4 packets whole,
// for every protocol at once. For IPv6 it leaves out the IP header, so there is
// one socket per protocol, and the addresses come with the packet instead.
type rawSocket struct {
	addr  netip.Addr
	proto byte // IPv6 only: 6 (TCP) or 17 (UDP)
}

func rawSockets(addrs []netip.Addr) (out []rawSocket) {
	for _, a := range addrs {
		if a.Is4() {
			out = append(out, rawSocket{addr: a})
		} else {
			out = append(out, rawSocket{a, windows.IPPROTO_TCP}, rawSocket{a, windows.IPPROTO_UDP})
		}
	}
	return out
}

func (r rawSocket) open() (windows.Handle, error) {
	family := windows.AF_INET6
	var sa windows.Sockaddr
	if r.addr.Is4() {
		family = windows.AF_INET
		sa = &windows.SockaddrInet4{Addr: r.addr.As4()}
	} else {
		s6 := &windows.SockaddrInet6{Addr: r.addr.As16()}
		fmt.Sscan(r.addr.Zone(), &s6.ZoneId)
		sa = s6
	}
	s, err := windows.Socket(family, windows.SOCK_RAW, int(r.proto)) // IPv4: 0 = all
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
	if r.addr.Is6() {
		if err := windows.SetsockoptInt(s, windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 1); err != nil {
			return fail("IPV6_PKTINFO", err)
		}
	}
	mode := uint32(rcvAllIPLevel)
	var n uint32
	if err := windows.WSAIoctl(s, sioRcvAll, (*byte)(unsafe.Pointer(&mode)), 4, nil, 0, &n, nil, 0); err != nil {
		return fail("SIO_RCVALL", err)
	}
	return s, nil
}

func (r rawSocket) read(ctx context.Context, s windows.Handle, got func(packet)) error {
	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		var p packet
		var ok bool
		var err error
		if r.addr.Is4() {
			var n int
			if n, _, err = windows.Recvfrom(s, buf, 0); err == nil {
				p, ok = parsePacket(buf[:n])
			}
		} else {
			var n int
			var src, dst netip.Addr
			if n, src, dst, err = recvIPv6(s, buf); err == nil && src.IsValid() && dst.IsValid() {
				p, ok = parseTransport(r.proto, src, dst, buf[:n])
			}
		}
		if errors.Is(err, windows.WSAETIMEDOUT) || errors.Is(err, windows.WSAEMSGSIZE) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read packet: %w", err)
		}
		if ok {
			got(p)
		}
	}
	return nil
}

// recvIPv6 reads one packet, without its IP header, and its two addresses.
func recvIPv6(s windows.Handle, buf []byte) (n int, src, dst netip.Addr, err error) {
	var from syscall.RawSockaddrAny
	// Room for WSACMSGHDR (16 bytes) and IN6_PKTINFO (address, then the
	// network card's number), as 64-bit words so that it is aligned.
	var control [8]uint64
	data := windows.WSABuf{Len: uint32(len(buf)), Buf: &buf[0]}
	msg := windows.WSAMsg{
		Name: &from, Namelen: int32(unsafe.Sizeof(from)),
		Buffers: &data, BufferCount: 1,
		Control: windows.WSABuf{Len: uint32(unsafe.Sizeof(control)), Buf: (*byte)(unsafe.Pointer(&control))},
	}
	var got uint32
	if err := windows.WSARecvMsg(s, &msg, &got, nil, nil); err != nil {
		return 0, src, dst, err
	}
	src = netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(&from)).Addr)
	c := unsafe.Slice((*byte)(unsafe.Pointer(&control)), unsafe.Sizeof(control))[:min(msg.Control.Len, 64)]
	if len(c) >= 32 && binary.LittleEndian.Uint32(c[8:]) == windows.IPPROTO_IPV6 && binary.LittleEndian.Uint32(c[12:]) == windows.IPV6_PKTINFO {
		dst = netip.AddrFrom16([16]byte(c[16:32]))
	}
	return int(got), src, dst, nil
}
