package main

import (
	"testing"
	"time"
)

func TestPacketTotals(t *testing.T) {
	p := &proxy{tun: &tunnel{}}
	wire := &memPipe{}
	pipe := packetPipe{ReadWriteCloser: wire, meter: &p.tun.traffic}
	peer := packetPipe{ReadWriteCloser: wire}
	buf := make([]byte, 1500)
	for range 16000 {
		peer.Write(buf)
		pipe.Read(buf)
		for range 2 {
			pipe.Write(buf)
			peer.Read(buf)
		}
	}
	wire.Write([]byte{0, 20, 1})
	if _, err := pipe.Read(buf); err == nil {
		t.Fatal("accepted truncated packet")
	}
	if _, err := pipe.Write(buf[:10]); err == nil {
		t.Fatal("accepted short packet")
	}
	p.tun.direct.Down.Store(12_000_000)
	p.tun.direct.Up.Store(6_000_000)
	total, direct := p.totals()
	if total.Down != 48_000_000 || total.Up != 24_000_000 || direct.Down != 12_000_000 || direct.Up != 6_000_000 {
		t.Fatal(total, direct)
	}
	p.traffic.down.Add(20)
	p.direct.Down.Add(10)
	total, direct = p.totals()
	if total.Down != 48_000_020 || direct.Down != 12_000_010 {
		t.Fatal(total, direct)
	}
}
func TestTrafficRate(t *testing.T) {
	if rate(48_000_100, 100, 2*time.Second) != "24,0 МБ/с" || rate(24_000_100, 100, 2*time.Second) != "12,0 МБ/с" {
		t.Fatal("wrong rate")
	}
	if rate(1, 2, time.Second) != "—" || rate(1, 0, 0) != "—" || rate(12, 0, 4*time.Second) != "—" {
		t.Fatal("stale rate")
	}
}
