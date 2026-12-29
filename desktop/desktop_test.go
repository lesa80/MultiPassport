package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"multipassport.local/v2/internal/device"
)

func profile() device.Session {
	return device.Session{Revision: "client", RulesRevision: "rev", PublicTCP: true, Targets: []device.Target{}, QueueOnly: true,
		Groups:       []device.Group{{ID: "home", Name: "Физическая сеть"}, {ID: "work", Name: "Рабочая сеть"}, {ID: "extra", Name: "Резервный VPN"}},
		DefaultQueue: []string{"home", "extra"}, QueueGroups: []string{"home", "extra", "work"}}
}
func TestSections(t *testing.T) {
	s := profile()
	dir := t.TempDir()
	save := func(id string, n int, b string) {
		t.Helper()
		if err := saveChoice(dir, s, id, n, b); err != nil {
			t.Fatal(err)
		}
	}
	check := func(q, r, d string) {
		t.Helper()
		data, e := readChoice(dir)
		if e != nil {
			t.Fatal(e)
		}
		got := data[s.Revision].sections(s)
		for i, want := range []string{q, r, d} {
			if strings.Join(got[i], ",") != want {
				t.Fatalf("section %d: %v", i, got)
			}
		}
	}
	check("home,extra", "work", "")
	save("work", 0, "extra")
	check("home,work,extra", "", "")
	save("work", 2, "")
	check("home,extra", "", "work")
	save("work", 3, "")
	check("home,work,extra", "", "")
	save("extra", 2, "")
	save("", 0, "")
	check("home", "work", "extra")
	save("home", 1, "")
	save("extra", 1, "")
	check("", "home,work,extra", "")
	all, _ := readChoice(dir)
	if all["client"].Queue == nil {
		t.Fatal("explicit empty queue lost")
	}
	s.QueueGroups = s.DefaultQueue
	if saveChoice(dir, s, "work", 0, "") == nil {
		t.Fatal("granted restricted interface")
	}
	s.QueueOnly = false
	if saveChoice(dir, s, "home", 0, "") == nil {
		t.Fatal("accepted obsolete policy")
	}
}
func TestQR(t *testing.T) {
	raw, _, err := device.Invitation("192.168.0.3:18784", []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	qr, err := qrcode.NewQRCodeWriter().Encode(raw, gozxing.BarcodeFormat_QR_CODE, 480, 480, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err = png.Encode(&buf, qr); err != nil {
		t.Fatal(err)
	}
	if got, err := decode(&buf); err != nil || got != raw {
		t.Fatal("invitation QR failed", err)
	}
	if _, err = decode(strings.NewReader("not png")); err == nil {
		t.Fatal("bad image accepted")
	}
}

func TestCONNECT(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := profile()
	dir := t.TempDir()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/v1/session" {
			json.NewEncoder(w).Encode(s)
			return
		}
		if r.Method != "CONNECT" || r.Host != "example.org:443" || r.Header.Get("X-MP-Queue") != "rev:1,0,2" || r.Header.Get("X-MP-Revision") != "client" {
			t.Error("wrong CONNECT", r.Host, r.Header.Get("X-MP-Queue"))
			http.Error(w, "bad", 400)
			return
		}
		h, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer h.Close()
		d, _ := json.Marshal(device.Decision{Flow: r.Header.Get("X-MP-Flow"), Target: r.Host, Revision: "client", App: "browser.exe", Exit: "work", Remote: "192.0.2.1:443", Shared: true})
		fmt.Fprintf(h, "HTTP/1.1 200 OK\r\nX-MP-Decision: %s\r\n\r\n", base64.RawURLEncoding.EncodeToString(d))
		io.Copy(h, b.Reader)
	}))
	key := filepath.Join(dir, "test.pem")
	if err := device.Generate(key, false); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(key, key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(pair.Leaf)
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	conf := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	conf.Certificates = []tls.Certificate{pair}
	c := device.Client{Mode: "proxy", Endpoint: srv.Listener.Addr().String(), TLS: conf}
	got, err := c.Session(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = saveChoice(dir, got, "work", 0, "home"); err != nil {
		t.Fatal(err)
	}
	try := func(app string) (*proxy, net.Conn, *bufio.Reader) {
		p, e := new(flowBudget).listen(ctx, dir, &upstream{c, got}, func(a, b netip.AddrPort) string { return app }, 0)
		if e != nil {
			t.Fatal(e)
		}
		local, e := net.DialTimeout("tcp4", p.addr.String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		local.SetDeadline(time.Now().Add(4 * time.Second))
		io.WriteString(local, "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n")
		return p, local, bufio.NewReader(local)
	}
	_, no, br := try("")
	defer no.Close()
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 403 {
		t.Fatal(err, "unknown owner allowed")
	}
	res.Body.Close()
	measured, yes, reader := try("browser.exe")
	defer yes.Close()
	res, err = http.ReadResponse(reader, nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatal("no tunnel", res, err)
	}
	msg := []byte("hello")
	yes.Write(msg)
	out := make([]byte, 5)
	if _, err = io.ReadFull(reader, out); err != nil || !slices.Equal(msg, out) {
		t.Fatal(err)
	}
	if err = saveChoice(dir, got, "work", 1, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = reader.ReadByte(); err != io.EOF {
		t.Fatal("shared stream survived change", err)
	}
	total, direct := measured.totals()
	if total.Down != 5 || total.Up != 5 || direct.Down != 0 || direct.Up != 0 {
		t.Fatal(total, direct)
	}
}
func TestScreens(t *testing.T) {
	a := test.NewApp()
	defer a.Quit()
	w := a.NewWindow("MultiPassport")
	root := filepath.Join(t.TempDir(), "profile")
	u := ui{a: a, w: w, root: root}
	raw, err := os.ReadFile("client.png")
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("icon missing")
	}
	appearance(a)
	snap := func(name string) {
		t.Helper()
		u.render()
		size := fyne.NewSize(410, 515)
		if name == "queue" || name == "mixed" {
			size = fyne.NewSize(418, 684)
		}
		w.Resize(size)
		w.Show()
		im := w.Canvas().Capture()
		if im.Bounds().Dx() > int(size.Width)+10 || im.Bounds().Dy() > int(size.Height)+10 {
			t.Error(name, im.Bounds())
		}
		if out := os.Getenv("MP_PREVIEW_DIR"); out != "" {
			f, e := os.Create(filepath.Join(out, name+".png"))
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			png.Encode(f, im)
		}
	}
	snap("welcome")
	os.MkdirAll(root, 0700)
	os.WriteFile(filepath.Join(root, "endpoint"), []byte("192.0.2.1:18784"), 0600)
	os.WriteFile(filepath.Join(root, "server.json"), []byte("{\"name\":\"Мой сервер\"}"), 0600)
	snap("home")
	u.active = &upstream{c: device.Client{Endpoint: "192.0.2.1:18784"}, s: profile()}
	u.cancel = func() {}
	// Snapshot only, no live statistics workers.
	ctx, stop := context.WithCancel(t.Context())
	stop()
	u.p = &proxy{ctx: ctx, addr: netip.MustParseAddrPort("127.0.0.1:51821")}
	snap("connected")
	u.p.tun = &tunnel{}
	u.p.mode.scope = "full"
	u.p.addr = netip.AddrPort{}
	snap("full")
	u.active.c.Endpoint = "192.168.1.10:18784"
	snap("queue")
	u.p.addr = netip.MustParseAddrPort("127.0.0.1:51821")
	if err := saveChoice(root, u.active.s, "extra", 2, ""); err != nil {
		t.Fatal(err)
	}
	snap("mixed")
	u.page = "traffic"
	snap("traffic")
	// The headless Fyne driver runs Do synchronously on the worker.
	// Use the saved endpoint to keep this snapshot deterministic and offline.
	u.active.c.Endpoint = "192.0.2.1:18784"
	u.page = "servers"
	snap("servers")
	if u.pathCancel != nil {
		t.Fatal("unexpected network probe during snapshot")
	}
}
