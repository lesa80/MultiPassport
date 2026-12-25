package device

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DirectStep inserts one device attempt into an explicit server order.
// Position counts from one. Pure device routes retain LocalInterface.
type DirectStep struct {
	Position  int    `json:"position"`
	Interface string `json:"interface"`
}

func (p *DirectStep) Valid(servers int) bool {
	return p != nil && ValidLocalInterface(p.Interface) && p.Position >= 1 && p.Position <= servers+1
}
func (p *DirectStep) Equal(other *DirectStep) bool {
	return p == other || p != nil && other != nil && *p == *other
}

type Target struct {
	DirectStep     *DirectStep `json:"directStep,omitempty"`
	DirectLast     bool        `json:"directLast,omitempty"`
	LocalInterface string      `json:"localInterface,omitempty"`
	AppMatch       *AppMatch   `json:"appMatch,omitempty"`
	Primary        string      `json:"primary,omitempty"`
	App            string      `json:"app,omitempty"`
	Protocol       string      `json:"protocol,omitempty"`
	Address        string      `json:"address"`
	Rule           string      `json:"rule"`
}

// Before explicit TUN permissions, a nonempty checks list granted access.
// Legacy checks remain available for on-demand diagnostics only.
func (s Session) TUNEnabled() bool {
	return (s.TUN || len(s.Checks) > 0) && (s.Settings == nil || s.Settings.Scope != "proxy")
}

type OutsideGroup struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Disabled bool   `json:"disabled"`
}

type Session struct {
	Outside       []OutsideGroup  `json:"outside,omitempty"`
	TUN           bool            `json:"tun,omitempty"`
	DNSFamily     bool            `json:"dnsFamily,omitempty"`
	AndroidV3     bool            `json:"androidV3,omitempty"`
	AppIdentities bool            `json:"appIdentities,omitempty"`
	QueueOnly     bool            `json:"queueOnly,omitempty"` // Switches affect the queue, never explicit routes.
	QueueGroups   []string        `json:"queueGroups"`         // nil: legacy policy, []: no groups allowed
	DefaultQueue  []string        `json:"defaultQueue,omitempty"`
	Groups        []Group         `json:"groups,omitempty"`
	AllowPrivate  bool            `json:"allowPrivate,omitempty"`
	Settings      *ClientSettings `json:"settings,omitempty"`
	ExternalPanel bool            `json:"externalPanel,omitempty"`
	External      bool            `json:"external,omitempty"`
	RulesRevision string          `json:"rulesRevision,omitempty"`
	Revision      string          `json:"revision"`
	Device        string          `json:"device"`
	PublicTCP     bool            `json:"publicTCP,omitempty"`
	Checks        []string        `json:"checks,omitempty"`
	Targets       []Target        `json:"targets"`
}
type Decision struct {
	Shared    bool     `json:"shared,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	Network   string   `json:"network,omitempty"`
	Flow      string   `json:"flow"`
	Revision  string   `json:"revision"`
	Target    string   `json:"target"`
	App       string   `json:"app"`
	Rule      string   `json:"rule,omitempty"`
	Exit      string   `json:"exit,omitempty"`
	Interface string   `json:"interface,omitempty"`
	Path      []string `json:"path,omitempty"`
	Remote    string   `json:"remote,omitempty"`
	DNS       string   `json:"dns,omitempty"`
	Attempts  []string `json:"attempts,omitempty"`
}

var AppName = regexp.MustCompile(`^[\pL\pN ._()+-]{1,96}$`)
var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func Address(raw string) (string, error) {
	h, p, err := net.SplitHostPort(raw)
	n, e := strconv.ParseUint(p, 10, 16)
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if err != nil || e != nil || n == 0 || strconv.Itoa(int(n)) != p || len(h) > 253 || !strings.ContainsAny(h, ".:") {
		return "", errors.New("укажите домен или IP и порт")
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Is4In6() || ip.Zone() != "" || !ip.IsGlobalUnicast() {
			return "", errors.New("недопустимый IP")
		}
	} else {
		for _, s := range strings.Split(h, ".") {
			if !label.MatchString(s) {
				return "", errors.New("недопустимое имя")
			}
		}
	}
	return net.JoinHostPort(h, p), nil
}

type Client struct {
	serverDir string
	DNSCache  *FamilyCache
	askFamily bool
	stage     string
	identity  *AppIdentity
	queue     string
	skip      string
	Mode      string
	Endpoint  string
	Prepare   func(*net.Dialer)
	DialLocal func(context.Context, Decision, bool, string) (net.Conn, Decision, error)
	TLS       *tls.Config
}

func (c Client) dial(ctx context.Context) (net.Conn, error) {
	nd := &net.Dialer{Timeout: 6 * time.Second}
	if c.Prepare != nil {
		c.Prepare(nd)
	}
	d := tls.Dialer{NetDialer: nd, Config: c.TLS}
	conn, err := d.DialContext(ctx, "tcp4", c.Endpoint)
	if err == nil {
		deadline := time.Now().Add(25 * time.Second)
		if until, ok := ctx.Deadline(); ok && until.Before(deadline) {
			deadline = until
		}
		conn.SetDeadline(deadline)
	}
	return conn, err
}
func (s Session) validProfile() bool {
	// A queue-only profile explicitly sends [] and the revision of the rule set.
	// Missing or null targets must never silently turn into a fallback route.
	return s.Revision != "" && (len(s.Targets) > 0 ||
		s.Targets != nil && s.PublicTCP && s.RulesRevision != "")
}

func (c Client) Session(ctx context.Context) (Session, error) {
	var s Session
	conn, err := c.dial(ctx)
	if err != nil {
		return s, err
	}
	defer conn.Close()
	req, err := http.NewRequest("GET", "https://"+ServerName+"/v1/session", nil)
	if err != nil {
		return s, err
	}
	req.Header.Set("User-Agent", "MultiPassport/"+Version+" "+c.Mode)
	req.Close = true
	if err = req.Write(conn); err != nil {
		return s, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return s, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return s, errors.New(resp.Status)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&s)
	if err == nil && !s.validProfile() {
		err = errors.New("пустой профиль")
	}
	if err == nil && ExternalEndpoint(c.Endpoint) && !s.External {
		return Session{}, errors.New("внешний доступ для устройства выключен на сервере")
	}
	if err == nil {
		err = rememberServer(c.serverDir, resp.Header.Get(ServerInfoHeader))
	}
	return s, err
}

type tunnel struct {
	net.Conn
	r *bufio.Reader
}

func (t *tunnel) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t *tunnel) CloseWrite() error          { return t.Conn.(*tls.Conn).CloseWrite() }

func (c Client) Open(ctx context.Context, rev, raw, app string) (net.Conn, Decision, error) {
	return c.OpenNetwork(ctx, rev, raw, app, "tcp4")
}

func (c Client) OpenNetwork(ctx context.Context, rev, raw, app, network string) (net.Conn, Decision, error) {
	if !ValidNetwork(network) {
		return nil, Decision{}, errors.New("неизвестный протокол")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, Decision{}, err
	}
	if !AppName.MatchString(app) {
		app = "unknown"
	}
	d := Decision{Flow: hex.EncodeToString(id[:]), Revision: rev, Target: raw, App: app}
	target, err := Address(raw)
	if err != nil {
		return nil, d, err
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, d, err
	}
	ok := false
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	req := &http.Request{Method: "CONNECT", Host: target, Header: make(http.Header)}
	req.Header.Set("User-Agent", "MultiPassport/"+Version+" "+c.Mode)
	req.Header.Set("X-MP-Version", "1")
	if network != "tcp4" {
		req.Header.Set("X-MP-Version", "2")
		req.Header.Set("X-MP-Network", network)
	}
	req.Header.Set("X-MP-Flow", d.Flow)
	if c.stage != "" {
		req.Header.Set(StageHeader, c.stage)
	}
	if c.askFamily {
		req.Header.Set("X-MP-DNS-Family", "ipv4")
	}
	if c.skip != "" {
		req.Header.Set("X-MP-Skip", c.skip)
	}
	if c.queue != "" {
		req.Header.Set("X-MP-Queue", c.queue)
	}
	req.Header.Set("X-MP-Revision", rev)
	if encoded := c.identity.header(); encoded != "" {
		req.Header.Set(IdentityHeader, encoded)
	}
	req.Header.Set("X-MP-App", base64.RawURLEncoding.EncodeToString([]byte(app)))
	if _, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target); err != nil {
		return nil, d, err
	}
	if err = req.Header.Write(conn); err != nil {
		return nil, d, err
	}
	if _, err = io.WriteString(conn, "\r\n"); err != nil {
		return nil, d, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, d, err
	}
	if resp.StatusCode != 200 {
		if c.stage != "" && resp.StatusCode == http.StatusBadGateway && resp.Header.Get(StageHeader) == "exhausted" {
			return nil, d, errStageExhausted
		}
		if c.askFamily && resp.StatusCode == http.StatusBadGateway && resp.Header.Get("X-MP-DNS-Family") == "ipv6-only" {
			return nil, d, errIPv6Only
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, d, fmt.Errorf("%s · %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var got Decision
	data, err := base64.RawURLEncoding.DecodeString(resp.Header.Get("X-MP-Decision"))
	if err != nil || json.Unmarshal(data, &got) != nil || (got.Network != network && !(network == "tcp4" && got.Network == "")) || got.Flow != d.Flow || got.Target != target || got.Revision != rev || got.App != app || got.Exit == "" || got.Remote == "" {
		return nil, d, errors.New("сервер не подтвердил маршрут потока")
	}
	conn.SetDeadline(time.Time{})
	ok = true
	return &tunnel{conn, reader}, got, nil
}
