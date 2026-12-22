//go:build linux

package linuxebpf

// sockets.go lists the TCP and UDP sockets that are open right now, with
// their programs, from /proc. The kernel side only reports connections that
// open while we are watching; this covers the ones that were there before.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Venkatesan7G/trafficam/internal/collector"
	"github.com/Venkatesan7G/trafficam/internal/event"
)

type procSocket struct {
	local, remote netip.AddrPort
	inode         uint64
}

// parseProcSockets reads /proc/net/tcp, tcp6, udp or udp6 (the format is
// described at parseProcNetTCP), leaving out listening TCP sockets.
func parseProcSockets(path string) []procSocket {
	fh, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer fh.Close()
	var out []procSocket
	sc := bufio.NewScanner(fh)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] == "0A" {
			continue
		}
		local, ok1 := parseProcAddr(f[1])
		remote, ok2 := parseProcAddr(f[2])
		inode, err := strconv.ParseUint(f[9], 10, 64)
		if ok1 && ok2 && err == nil && inode != 0 {
			out = append(out, procSocket{local, remote, inode})
		}
	}
	return out
}

// parseProcAddr reads "0100007F:0016": the address as 32-bit words in the
// CPU's own byte order, then the port.
func parseProcAddr(s string) (netip.AddrPort, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	b, err2 := hex.DecodeString(a)
	if err != nil || err2 != nil || (len(b) != 4 && len(b) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(b[i:]))
	}
	ip, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), true
}

func openConns(procRoot string) []collector.Conn {
	type sock struct {
		procSocket
		proto event.Proto
	}
	var socks []sock
	want := map[uint64]bool{}
	for _, f := range []struct {
		name  string
		proto event.Proto
	}{{"tcp", event.TCP}, {"tcp6", event.TCP}, {"udp", event.UDP}, {"udp6", event.UDP}} {
		for _, s := range parseProcSockets(filepath.Join(procRoot, "net", f.name)) {
			socks = append(socks, sock{s, f.proto})
			want[s.inode] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	owners := socketOwners(procRoot, want)
	procs := newProcResolver(procRoot, "")
	var out []collector.Conn
	for _, s := range socks {
		pid, ok := owners[s.inode]
		if !ok {
			continue
		}
		ppid, comm, _ := readStat(procRoot, pid)
		_, pcomm, _ := readStat(procRoot, ppid)
		info := procs.Resolve(procFacts{PID: pid, PPID: ppid, Comm: comm, PComm: pcomm})
		p := event.Program{PID: pid, Name: info.Name, Path: info.Path, Parent: info.Parent}
		setUnit(&p, info.Unit)
		out = append(out, collector.Conn{Proto: s.proto, Program: p, Local: s.local, Remote: s.remote})
	}
	return out
}
