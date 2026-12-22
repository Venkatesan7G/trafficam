package peek

import "net/netip"

// direction says whether a packet was sent (out) or received by this PC. ok
// is false for packets that are neither, such as other computers' broadcasts,
// and for traffic that never leaves this PC.
func direction(p packet, mine map[netip.Addr]bool) (out, ok bool) {
	src, dst := mine[p.Src.Addr()], mine[p.Dst.Addr()]
	return src, src != dst
}
