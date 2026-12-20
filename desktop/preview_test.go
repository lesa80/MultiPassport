package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"unicode/utf16"

	"fyne.io/fyne/v2"
)

func TestCameraNames(t *testing.T) {
	names := []string{"Integrated IR Camera", "Встроенная камера"}
	var data bytes.Buffer
	binary.Write(&data, binary.LittleEndian, uint32(len(names)))
	for _, name := range names {
		raw := utf16.Encode([]rune(name))
		binary.Write(&data, binary.LittleEndian, uint32(len(raw)))
		binary.Write(&data, binary.LittleEndian, raw)
	}
	valid := data.Bytes()
	got, err := readCameras(&data)
	if err != nil || !slices.Equal(got, names) || preferredCamera(got) != 1 {
		t.Fatal(got, err)
	}
	for _, raw := range [][]byte{valid[:len(valid)-1], {65, 0, 0, 0}, {1, 0, 0, 0, 0, 1, 0, 0}} {
		if _, err := readCameras(bytes.NewReader(raw)); err == nil {
			t.Fatal("malformed camera list accepted")
		}
	}
}
func TestCameraFailoverAndSwitch(t *testing.T) {
	for _, manual := range []bool{false, true} {
		var attempts []int
		var change context.CancelFunc
		take := func(ctx context.Context, index int, frame func(image.Image) bool) error {
			attempts = append(attempts, index)
			if len(attempts) > 3 {
				t.Fatal("unbounded retries")
			}
			if manual && len(attempts) == 1 {
				change()
				return ctx.Err()
			}
			return errors.New("camera not ready")
		}
		_, err := scanCameras(t.Context(), []string{"IR Camera", "Camera"}, take, func(_ int, cancel context.CancelFunc) { change = cancel }, func(image.Image) {})
		want := []int{1, 0}
		if manual {
			want = append(want, 1)
		}
		if err == nil || !slices.Equal(attempts, want) {
			t.Fatal(attempts, err)
		}
	}
}
func TestQueueDropBoundaries(t *testing.T) {
	top, size := fyne.NewPos(6, 100), fyne.NewSize(400, 36)
	for _, pos := range []fyne.Position{fyne.NewPos(10, 99), fyne.NewPos(5, 110), fyne.NewPos(10, 136), fyne.NewPos(406, 104)} {
		if inside(pos, top, size) {
			t.Fatal("outside drop", pos)
		}
	}
	if !inside(fyne.NewPos(20, 115), top, size) {
		t.Fatal("lost valid drop")
	}
}
func TestProxyPortPreference(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profile")
	if loadPort(root) != 0 {
		t.Fatal("unexpected port")
	}
	ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	busy := ln.Addr().(*net.TCPAddr).Port
	if e = rememberPort(root, busy); e != nil || loadPort(root) != busy {
		t.Fatal("lost saved port", e)
	}
	who := func(netip.AddrPort, netip.AddrPort) string { return "" }
	p, e := new(flowBudget).listenPreferred(t.Context(), root, &upstream{}, who, loadPort(root))
	if e != nil || !p.addr.Addr().IsLoopback() || int(p.addr.Port()) == busy {
		t.Fatal("expected a different loopback port", e)
	}
	ln.Close()
	q, e := new(flowBudget).listenPreferred(t.Context(), root, &upstream{}, who, loadPort(root))
	if e != nil || int(q.addr.Port()) != busy {
		t.Fatal("preferred port not restored", e)
	}
}
