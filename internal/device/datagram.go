package device

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

var Virtual6 = netip.MustParsePrefix("fd4d:5054:3200::/112")
var public6 = netip.MustParsePrefix("2000::/3")
var transition6 = []netip.Prefix{netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32")}

func Public6(a netip.Addr) bool {
	if !public6.Contains(a) || a.Zone() != "" {
		return false
	}
	for _, prefix := range transition6 {
		if prefix.Contains(a) {
			return false
		}
	}
	return true
}

func ValidNetwork(network string) bool {
	switch network {
	case "tcp4", "tcp6", "udp4", "udp6":
		return true
	}
	return false
}

// A CONNECT v2 stream represents one connected UDP socket. Each frame
// carries one datagram, including empty ones. Never accept an address in a frame.
const MaxPacket = 65507

func ReadPacket(r io.Reader, buf []byte) (int, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n > MaxPacket || n > len(buf) {
		return 0, io.ErrShortBuffer
	}
	return io.ReadFull(r, buf[:n])
}
func WritePacket(w io.Writer, data []byte) error {
	if len(data) > MaxPacket {
		return io.ErrShortBuffer
	}
	frame := make([]byte, len(data)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(data)))
	copy(frame[2:], data)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

// A completed or idle flow owns both endpoints. Closing either unblocks
// the other pump. Count payload bytes only, without the length prefixes.
func RelayPackets(stream net.Conn, reader io.Reader, packet net.Conn, count func(toStream bool, n int)) error {
	return relayPackets(stream, reader, packet, count, true)
}

func RelayLocalPackets(remote, packet net.Conn) error {
	return relayPackets(remote, remote, packet, nil, false)
}

func relayPackets(stream net.Conn, reader io.Reader, packet net.Conn, count func(bool, int), framed bool) error {
	done := make(chan error, 2)
	pump := func(toStream bool) error {
		buf := make([]byte, 65535)
		for {
			var n int
			var err error
			if toStream {
				n, err = packet.Read(buf)
			} else if !framed {
				n, err = reader.Read(buf)
			} else {
				n, err = ReadPacket(reader, buf)
			}
			if err != nil {
				return err
			}
			expiry := time.Now().Add(90 * time.Second)
			stream.SetDeadline(expiry)
			packet.SetDeadline(expiry)
			if toStream && !framed {
				_, err = stream.Write(buf[:n])
			} else if toStream {
				err = WritePacket(stream, buf[:n])
			} else {
				var written int
				written, err = packet.Write(buf[:n])
				if err == nil && written != n {
					return io.ErrShortWrite
				}
			}
			if err != nil {
				return err
			}
			if count != nil {
				count(toStream, n)
			}
		}
	}
	expiry := time.Now().Add(90 * time.Second)
	stream.SetDeadline(expiry)
	packet.SetDeadline(expiry)
	go func() { done <- pump(true) }()
	go func() { done <- pump(false) }()
	err := <-done
	stream.Close()
	packet.Close()
	<-done
	var timeout net.Error
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.As(err, &timeout) && timeout.Timeout() {
		return nil
	}
	return err
}
