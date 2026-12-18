package device

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestFrames(t *testing.T) {
	var stream bytes.Buffer
	payloads := [][]byte{nil, {1}, {3, 2, 1}, bytes.Repeat([]byte{42}, MaxPacket)}
	for _, p := range payloads {
		if err := WritePacket(&stream, p); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, MaxPacket)
	for _, p := range payloads {
		n, err := ReadPacket(&stream, buf)
		if err != nil || !bytes.Equal(p, buf[:n]) {
			t.Fatal(n, err)
		}
	}
	if err := WritePacket(&stream, append(buf, 1)); err != io.ErrShortBuffer {
		t.Fatal(err)
	}
	if _, err := ReadPacket(bytes.NewReader([]byte{0, 2, 1}), buf); err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
	if _, err := ReadPacket(bytes.NewReader([]byte{255, 255}), buf); err != io.ErrShortBuffer {
		t.Fatal(err)
	}
}
func TestPacketRelay(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			c, err := net.DialUDP("udp", nil, sink.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			client, server := net.Pipe()
			defer client.Close()
			done := make(chan error, 1)
			go func() { done <- RelayPackets(server, server, c, nil) }()
			deadline := time.Now().Add(3 * time.Second)
			client.SetDeadline(deadline)
			sink.SetDeadline(deadline)
			buf := make([]byte, 4096)
			for _, v := range [][]byte{{2}, {0, 1, 2, 4}, bytes.Repeat([]byte{123}, 1400)} {
				if err := WritePacket(client, v); err != nil {
					t.Fatal(err)
				}
				n, src, err := sink.ReadFromUDP(buf)
				if err != nil || !bytes.Equal(v, buf[:n]) {
					t.Fatal(n, err)
				}
				if _, err = sink.WriteToUDP(buf[:n], src); err != nil {
					t.Fatal(err)
				}
				n, err = ReadPacket(client, buf)
				if err != nil || !bytes.Equal(v, buf[:n]) {
					t.Fatal(n, err)
				}
			}
			client.Close()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("stuck relay")
			}
		})
	}
}
func TestIPv6Address(t *testing.T) {
	for _, raw := range []string{"[::1]:443", "[::ffff:8.8.8.8]:53", "[fe80::1%en0]:443", "[2001::1%en0]:10", "[ff02::1]:80", "[::]:5"} {
		if _, err := Address(raw); err == nil {
			t.Fatal(raw)
		}
	}
	if got, err := Address("[2606:4700::1111]:443"); err != nil || got != "[2606:4700::1111]:443" {
		t.Fatal(got, err)
	}
}
