package peek

import (
	"encoding/binary"
	"net/netip"

	"github.com/Venkatesan7G/trafficam/internal/event"
)

// packet is the part of one IP packet we look at.
type packet struct {
	Proto    event.Proto // TCP or UDP
	Src, Dst netip.AddrPort
	Payload  []byte // points into the read buffer; copy before keeping
}

// parsePacket reads a raw IPv4 or IPv6 packet. ok is false for anything that
// is not TCP or UDP with contents: pure acknowledgements, pings, later
// fragments (they have no port numbers) and malformed packets.
func parsePacket(b []byte) (p packet, ok bool) {
	if len(b) < 20 {
		return p, false
	}
	var src, dst netip.Addr
	var proto byte
	switch b[0] >> 4 {
	case 4:
		hl := int(b[0]&15) * 4
		total := int(binary.BigEndian.Uint16(b[2:]))
		if total == 0 { // left empty by network cards that split packets themselves
			total = len(b)
		}
		if hl < 20 || total < hl || len(b) < hl || binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
			return p, false
		}
		proto = b[9]
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		b = b[hl:min(total, len(b))] // drops Ethernet padding
	case 6:
		if len(b) < 40 {
			return p, false
		}
		n := int(binary.BigEndian.Uint16(b[4:]))
		proto = b[6]
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		if n == 0 {
			n = len(b) - 40
		}
		b = b[40:min(40+n, len(b))]
		for proto == 0 || proto == 43 || proto == 60 { // hop-by-hop, routing, destination options
			if len(b) < 8 {
				return p, false
			}
			l := (int(b[1]) + 1) * 8
			if len(b) < l {
				return p, false
			}
			proto, b = b[0], b[l:]
		}
	default:
		return p, false
	}
	return parseTransport(proto, src, dst, b)
}

func parseTransport(proto byte, src, dst netip.Addr, b []byte) (p packet, ok bool) {
	switch proto {
	case 6:
		if len(b) < 20 {
			return p, false
		}
		hl := int(b[12]>>4) * 4
		if hl < 20 || len(b) < hl {
			return p, false
		}
		p.Proto, p.Payload = event.TCP, b[hl:]
	case 17:
		if len(b) < 8 {
			return p, false
		}
		p.Proto, p.Payload = event.UDP, b[8:]
	default:
		return p, false
	}
	p.Src = netip.AddrPortFrom(src.Unmap(), binary.BigEndian.Uint16(b))
	p.Dst = netip.AddrPortFrom(dst.Unmap(), binary.BigEndian.Uint16(b[2:]))
	if p.Proto == event.TCP && len(p.Payload) == 1 && p.Payload[0] == 0 {
		return p, false // a TCP keep-alive, not something a program sent
	}
	return p, len(p.Payload) > 0
}
