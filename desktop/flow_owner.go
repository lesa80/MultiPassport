package main

import (
	"encoding/binary"
	"net/netip"
)

// OWNER_PID rows are different for IPv4 and IPv6. UDP has no peer in
// the OS table, so reject ambiguous port sharing, even on wildcard binds.
func tablePID(data []byte, src, dst netip.AddrPort, udp bool) uint32 {
	if len(data) < 4 || !src.IsValid() || !dst.IsValid() || src.Addr().BitLen() != dst.Addr().BitLen() {
		return 0
	}
	v6 := src.Addr().Is6()
	size, local, port, state, remotePort := 24, 4, 8, 0, 16
	switch {
	case udp && v6:
		size, local, port = 28, 0, 20
	case udp:
		size, local, port = 12, 0, 4
	case v6:
		size, local, port, state, remotePort = 56, 0, 20, 48, 44
	}
	count := int(binary.LittleEndian.Uint32(data))
	if count < 0 || count > (len(data)-4)/size {
		return 0
	}
	addr := func(r []byte, i int) netip.Addr {
		if v6 {
			return netip.AddrFrom16([16]byte(r[i : i+16]))
		}
		return netip.AddrFrom4([4]byte(r[i : i+4]))
	}
	var found uint32
	for i := 0; i < count; i++ {
		r := data[4+i*size : 4+(i+1)*size]
		if binary.BigEndian.Uint16(r[port:]) != src.Port() {
			continue
		}
		a := addr(r, local)
		if a != src.Addr() && !(udp && a.IsUnspecified()) {
			continue
		}
		if !udp {
			status := binary.LittleEndian.Uint32(r[state:])
			if status != 5 && status != 3 || addr(r, port+4) != dst.Addr() || binary.BigEndian.Uint16(r[remotePort:]) != dst.Port() {
				continue
			}
		}
		pid := binary.LittleEndian.Uint32(r[size-4:])
		if pid == 0 || found != 0 && pid != found {
			return 0
		}
		found = pid
	}
	return found
}
