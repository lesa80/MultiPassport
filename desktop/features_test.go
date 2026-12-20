package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/draw"
	"io"
	"net/netip"
	"os"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"golang.org/x/net/dns/dnsmessage"
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/macclient/capture/packet"
)

func TestCameraInvitation(t *testing.T) {
	raw, _, e := device.Invitation("192.168.0.3:18784", []byte("test"))
	if e != nil {
		t.Fatal(e)
	}
	for _, text := range []string{"https://example.org", raw} {
		qr, e := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, 480, 480, nil)
		if e != nil {
			t.Fatal(e)
		}
		gray := image.NewGray(image.Rect(0, 0, 640, 480))
		draw.Draw(gray, gray.Bounds(), image.White, image.Point{}, draw.Src)
		draw.Draw(gray, image.Rect(80, 0, 560, 480), qr, image.Point{}, draw.Src)
		var b bytes.Buffer
		binary.Write(&b, binary.LittleEndian, [2]uint32{640, 480})
		b.Write(gray.Pix)
		im, e := readFrame(&b)
		if e != nil {
			t.Fatal(e)
		}
		code, e := decodeFrame(im)
		if text == raw && (code != raw || e != nil) || text != raw && (code != "" || e == nil) {
			t.Fatal("wrong QR decision")
		}
	}
	if _, e := readFrame(bytes.NewReader(bytes.Repeat([]byte{255}, 8))); e == nil {
		t.Fatal("oversized image accepted")
	}
}

type memPipe struct{ bytes.Buffer }

func (*memPipe) Close() error { return nil }
func TestIPFraming(t *testing.T) {
	r := new(memPipe)
	p := packetPipe{ReadWriteCloser: r}
	for _, n := range []int{20, 1500} {
		if _, e := p.Write(bytes.Repeat([]byte{42}, n)); e != nil {
			t.Fatal(e)
		}
	}
	b := make([]byte, 1500)
	for _, n := range []int{20, 1500} {
		if m, e := p.Read(b); e != nil || m != n || b[n-1] != 42 {
			t.Fatal(m, e)
		}
	}
	if _, e := p.Write(make([]byte, 1501)); e != io.ErrShortBuffer {
		t.Fatal(e)
	}
	r.Write([]byte{0, 25, 1})
	if _, e := p.Read(b); e == nil {
		t.Fatal("short packet")
	}
}
func TestDevicePlan(t *testing.T) {
	s := profile()
	for _, c := range []struct {
		scope             string
		proxy, tun, valid bool
	}{
		{"proxy", true, false, true}, {"proxy", false, false, false}, {"full", false, true, true}, {"scoped", true, true, true}, {"full", true, false, false}, {"other", true, true, false},
	} {
		s.Settings = &device.ClientSettings{Scope: c.scope, Proxy: c.proxy}
		s.TUN = c.tun
		m, e := plan(s)
		if c.valid != (e == nil) || c.valid && (m.scope != c.scope || m.proxy != c.proxy) {
			t.Fatal(c, m, e)
		}
	}
	s.TUN = true
	s.PublicTCP = false
	s.Settings.Scope = "full"
	if _, e := plan(s); e == nil {
		t.Fatal("full scope without grant")
	}
}
func TestScopedDNS(t *testing.T) {
	s := profile()
	s.Targets = []device.Target{{Address: "example.org:443"}}
	forwards := 0
	h := packet.Handler{Names: packet.NewNames(s, false), OtherDNS: func(q []byte) ([]byte, error) { forwards++; return q, nil }}
	for _, name := range []string{"example.org.", "other.example.net.", "a.tun.multipassport.test."} {
		q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		buf, e := q.Pack()
		if e != nil {
			t.Fatal(e)
		}
		out, e := h.Answer(buf)
		if e != nil {
			t.Fatal(e)
		}
		if name == "example.org." {
			var reply dnsmessage.Message
			if reply.Unpack(out) != nil || len(reply.Answers) != 1 {
				t.Fatal("missing synthetic answer")
			}
		}
	}
	if forwards != 1 {
		t.Fatal("DNS scope", forwards)
	}
}
func TestSocketRows(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		src := netip.MustParseAddrPort("192.0.2.1:3050")
		dst := netip.MustParseAddrPort("198.18.0.4:443")
		if v6 {
			src = netip.MustParseAddrPort("[2001:db8::1]:3050")
			dst = netip.MustParseAddrPort("[fd4d:5054:3200::4]:443")
		}
		for _, udp := range []bool{true, false} {
			size, off, port, state := 24, 4, 8, 0
			if v6 {
				size, off, port, state = 56, 0, 20, 48
			}
			if udp {
				size, off, port = 12, 0, 4
				if v6 {
					size, port = 28, 20
				}
			}
			data := make([]byte, 4+size)
			data[0] = 1
			r := data[4:]
			copy(r[off:], src.Addr().AsSlice())
			binary.BigEndian.PutUint16(r[port:], src.Port())
			if !udp {
				r[state] = 5
				copy(r[port+4:], dst.Addr().AsSlice())
				if v6 {
					binary.BigEndian.PutUint16(r[44:], dst.Port())
				} else {
					binary.BigEndian.PutUint16(r[16:], dst.Port())
				}
			}
			r[size-4] = 42
			if tablePID(data, src, dst, udp) != 42 {
				t.Fatal("owner not resolved", v6, udp)
			}
			if udp {
				data = append(data, r...)
				data[0] = 2
				data[len(data)-4] = 43
				if tablePID(data, src, dst, true) != 0 {
					t.Fatal("ambiguous UDP owner")
				}
			}
		}
	}
}

func TestRecoverSettings(t *testing.T) {
	root := t.TempDir()
	markResume(root, true)
	if _, e := os.Stat(resumeMarker(root)); e != nil {
		t.Fatal(e)
	}
	markResume(root, false)
	if _, e := os.Stat(resumeMarker(root)); !os.IsNotExist(e) {
		t.Fatal("manual stop did not clear resume")
	}
	a, b := profile(), profile()
	b.Settings = &device.ClientSettings{Scope: "full", Recover: true}
	if !settingsChanged(a, b) {
		t.Fatal("new settings ignored")
	}
	a.Settings = &device.ClientSettings{Scope: "full", Recover: true}
	if settingsChanged(a, b) {
		t.Fatal("identical settings triggered restart")
	}
	b.Settings.UDP = "all"
	if !settingsChanged(a, b) {
		t.Fatal("new UDP rights ignored")
	}
}
