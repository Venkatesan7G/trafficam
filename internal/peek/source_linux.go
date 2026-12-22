//go:build linux

package peek

import (
	"context"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// systemSource reads copies of packets from a packet socket, like tcpdump
// does. It needs CAP_NET_RAW, which the watcher already has for DNS names.
func systemSource(ctx context.Context, got func(p packet, out bool)) error {
	proto := uint16(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(proto<<8|proto>>8))
	if err != nil {
		return fmt.Errorf("open packet socket: %w", err)
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	// Wake up often to notice ctx being cancelled.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 300_000}); err != nil {
		return err
	}
	loop := map[int]bool{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		loop[i.Index] = i.Flags&net.FlagLoopback != 0
	}
	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EAGAIN || err == unix.EINTR || err == unix.ENETDOWN {
			continue
		}
		if err != nil {
			return fmt.Errorf("read packet: %w", err)
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || loop[ll.Ifindex] {
			continue
		}
		out := ll.Pkttype == unix.PACKET_OUTGOING
		if !out && ll.Pkttype != unix.PACKET_HOST {
			continue // broadcasts and other computers' traffic
		}
		if p, ok := parsePacket(buf[:n]); ok {
			got(p, out)
		}
	}
	return nil
}
