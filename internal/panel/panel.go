package panel

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"multipassport.local/v2/internal/device"
)

// Each launch gets a fresh loopback port. Only the one-time ticket goes in
// the browser fragment. Neither the server key nor a certificate is exported.
type panelBridge struct {
	mu                    sync.Mutex
	host, ticket, session string
	until, expires        time.Time
	transport             http.RoundTripper
}

func newBridge(host string, tr http.RoundTripper) (*panelBridge, error) {
	var tokens [64]byte
	if _, err := rand.Read(tokens[:]); err != nil {
		return nil, err
	}
	return &panelBridge{host: host, transport: tr, ticket: hex.EncodeToString(tokens[:32]), session: hex.EncodeToString(tokens[32:]), until: time.Now().Add(time.Minute), expires: time.Now().Add(8 * time.Hour)}, nil
}

func (b *panelBridge) expired() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return time.Now().After(b.until)
}

func (b *panelBridge) authorize(r *http.Request) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if now.After(b.until) || now.After(b.expires) {
		return "", false
	}
	login := r.URL.Path == "/api/login" && r.Method == "POST"
	if login != (b.ticket != "") {
		return "", false
	}
	want := b.session
	if login {
		want = b.ticket
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+want)) != 1 {
		return "", false
	}
	b.until = now.Add(15 * time.Minute)
	if login {
		b.ticket = ""
		return b.session, true
	}
	return "", true
}

func (b *panelBridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Host != b.host || r.RequestURI != r.URL.Path || r.Method != "GET" && r.Method != "POST" ||
		(r.Method == "POST" || r.Header.Get("Origin") != "") && r.Header.Get("Origin") != "http://"+b.host {
		http.Error(w, "Доступ запрещён", 403)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /", "GET /app.js", "GET /app.css":
	case "GET /api/route-options", "POST /api/setup", "POST /api/queue-preview", "POST /api/route-confirm", "POST /api/dns-binding",
		"GET /api/state", "POST /api/login", "POST /api/clients", "POST /api/probe", "POST /api/config", "POST /api/vpn", "POST /api/managed-vpn":
		session, ok := b.authorize(r)
		if !ok {
			http.Error(w, "Откройте веб-интерфейс из приложения заново", 401)
			return
		}
		if session != "" {
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, session)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	// Construct a new request. Never forward browser credentials, Host,
	// cookies, arbitrary paths or proxy control headers to the device port.
	var body io.Reader
	if r.Method == "POST" {
		body = http.MaxBytesReader(w, r.Body, 128<<10)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, "https://"+device.ServerName+"/v1/panel"+r.URL.Path, body)
	if err != nil {
		http.Error(w, "Неверный запрос", 400)
		return
	}
	req.Header.Set("User-Agent", "MultiPassport/"+device.Version+" panel")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := b.transport.RoundTrip(req)
	if err != nil {
		http.Error(w, "Не удалось установить защищённое соединение с сервером", 502)
		return
	}
	defer res.Body.Close()
	for _, h := range []string{"Content-Type", "Content-Security-Policy"} {
		if value := res.Header.Get(h); value != "" {
			w.Header().Set(h, value)
		}
	}
	w.WriteHeader(res.StatusCode)
	io.Copy(w, res.Body)
}

func Serve(ctx context.Context, c device.Client, ready func(string)) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	tr := &http.Transport{TLSClientConfig: c.TLS, DisableKeepAlives: true, DisableCompression: true,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 90 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 5 * time.Second}
			if c.Prepare != nil {
				c.Prepare(d)
			}
			return d.DialContext(ctx, "tcp4", c.Endpoint)
		}}
	b, err := newBridge(ln.Addr().String(), tr)
	if err != nil {
		return err
	}
	srv := http.Server{Handler: b, ReadTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, WriteTimeout: 95 * time.Second, MaxHeaderBytes: 8192}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				srv.Close()
				return
			case <-tick.C:
				if b.expired() {
					srv.Close()
					return
				}
			}
		}
	}()
	ready(fmt.Sprintf("http://%s/#login=%s", b.host, b.ticket))
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
