package main

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"os"
	"testing"
	"time"
)

func TestTunnelBytes(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	counters := new(trafficCounters)
	u := utun{os.NewFile(uintptr(pair[0]), "tun"), make(chan struct{}), counters}
	peer := os.NewFile(uintptr(pair[1]), "peer")
	defer peer.Close()
	defer u.Close()
	packet := make([]byte, 44)
	packet[4] = 0x60
	if _, err := peer.Write(packet); err != nil {
		t.Fatal(err)
	} // invalid family
	binary.BigEndian.PutUint32(packet, 30)
	if _, err := peer.Write(packet); err != nil {
		t.Fatal(err)
	}
	if n, err := u.Read(make([]byte, 1504)); err != nil || n != 40 {
		t.Fatal(n, err)
	}
	packet[4] = 0x45
	if n, err := u.Write(packet[:24]); err != nil || n != 20 {
		t.Fatal(n, err)
	}
	if _, err := u.Write(packet[:4]); err == nil {
		t.Fatal("short frame")
	}
	u.Close()
	if _, err := u.Write(packet); err == nil {
		t.Fatal("failed writes must not count")
	}
	if got := counters.snapshot(time.Second); got != (trafficFrame{Nanos: 1e9, Down: 20, Up: 40}) {
		t.Fatal(got)
	}
}

func TestSeparateDirect(t *testing.T) {
	var c trafficCounters
	c.direct.Down.Add(5000000000)
	c.direct.Up.Add(32)
	if got := c.snapshot(0); got != (trafficFrame{DirectDown: 5000000000, DirectUp: 32}) {
		t.Fatal(got)
	}
}
