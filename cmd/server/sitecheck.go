package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"multipassport.local/v2/internal/diagnostic"
	"multipassport.local/v2/internal/exits"
)

// Parse only the buffered first record. Neither reads nor alerts can reach
// the live connection. SNI must agree with the authorized CONNECT target.
type helloRecord struct {
	net.Conn
	data *bytes.Reader
}

func (h helloRecord) Read(b []byte) (int, error) { return h.data.Read(b) }
func (h helloRecord) Write([]byte) (int, error)  { return 0, io.ErrClosedPipe }

func browserHTTPS(client net.Conn, data []byte, host, port string) bool {
	if port != "443" || len(data) == 0 || data[0] != 22 || net.ParseIP(host) != nil {
		return false
	}
	web := false
	parser := tls.Server(helloRecord{client, bytes.NewReader(data)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			web = strings.EqualFold(h.ServerName, strings.TrimSuffix(host, ".")) && (slices.Contains(h.SupportedProtos, "h2") || slices.Contains(h.SupportedProtos, "http/1.1"))
			return nil, io.EOF
		}})
	_ = parser.Handshake()
	return web
}

type siteKey struct{ host, device, remote string }
type siteChecks struct {
	sync.Mutex
	good map[siteKey]time.Time
}

// A ServerHello alone doesn't establish that HTTP headers can come back.
// Probe the same public endpoint before committing the client's TLS session.
func (s *siteChecks) check(ctx context.Context, host string, route exits.Result) error {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !route.CanProbeHTTPS(host) {
		return nil
	}
	key := siteKey{host, route.Device, route.Remote}
	s.Lock()
	until := s.good[key]
	s.Unlock()
	if time.Now().Before(until) {
		return nil
	}
	tr := &http.Transport{DialContext: route.DialHTTPSProbe, ForceAttemptHTTP2: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10}
	defer tr.CloseIdleConnections()
	if err := headSite(ctx, host, tr); err != nil {
		return fmt.Errorf("проверка HTTPS %s через %s: %w", host, route.Remote, err)
	}
	s.Lock()
	if s.good == nil || len(s.good) >= 256 {
		s.good = make(map[siteKey]time.Time)
	}
	s.good[key] = time.Now().Add(30 * time.Second)
	s.Unlock()
	return nil
}

func headSite(ctx context.Context, host string, tr http.RoundTripper) error {
	u := url.URL{Scheme: "https", Host: host, Path: "/"}
	req, err := diagnostic.NewRequest(ctx, http.MethodHead, u.String())
	if err != nil {
		return err
	}
	// No credentials, user URL, redirects or shared connection pool.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
