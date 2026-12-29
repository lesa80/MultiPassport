package device

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Only metadata for explicit device routes. Never include URLs, payload,
// local credentials or an identifier for a different device.
type LocalReport struct {
	ID        string
	Target    string
	App       string
	Identity  *AppIdentity
	Network   string
	Interface string
	DNS       string
	Remote    string
	Failure   string
	Ended     bool
	Up, Down  int64
}

// DirectTraffic belongs to one capture session. It counts only the physical
// socket of a selected direct step, never a proxy fallback or the reports.
type DirectTraffic struct {
	Down, Up atomic.Uint64
}

// TrackDirect must be called before the first Open.
func (r *GroupFlows) TrackDirect(t *DirectTraffic) { r.reports.traffic = t }

type measuredSocket struct {
	traffic *DirectTraffic
	net.Conn
	up, down atomic.Int64
	end      chan struct{}
	once     sync.Once
}

func (m *measuredSocket) Read(b []byte) (int, error) {
	n, err := m.Conn.Read(b)
	m.down.Add(int64(n))
	if m.traffic != nil {
		m.traffic.Down.Add(uint64(n))
	}
	return n, err
}
func (m *measuredSocket) Write(b []byte) (int, error) {
	n, err := m.Conn.Write(b)
	m.up.Add(int64(n))
	if m.traffic != nil {
		m.traffic.Up.Add(uint64(n))
	}
	return n, err
}
func (m *measuredSocket) CloseWrite() error {
	if x, ok := m.Conn.(interface{ CloseWrite() error }); ok {
		return x.CloseWrite()
	}
	return nil
}
func (m *measuredSocket) Close() error {
	err := m.Conn.Close()
	m.once.Do(func() { close(m.end) })
	return err
}

type reportJob struct {
	client Client
	data   LocalReport
}

// One bounded queue per capture worker or HTTP listener. A slow or
// unreachable control plane never blocks the media socket.
type localReports struct {
	traffic *DirectTraffic
	once    sync.Once
	jobs    chan reportJob
}

func (q *localReports) send(c Client, data LocalReport) {
	q.once.Do(func() {
		q.jobs = make(chan reportJob, 256)
		go func() {
			for job := range q.jobs {
				batch := []LocalReport{job.data}
				for len(batch) < 24 && len(q.jobs) > 0 {
					next := <-q.jobs
					if next.client.Endpoint != job.client.Endpoint || next.client.TLS != job.client.TLS {
						job.client.sendLocal(batch)
						job = next
						batch = nil
					}
					batch = append(batch, next.data)
				}
				job.client.sendLocal(batch)
			}
		}()
	})
	select {
	case q.jobs <- reportJob{c, data}:
	default:
	}
}
func (q *localReports) track(c Client, d Decision, conn net.Conn, err error) net.Conn {
	if c.TLS == nil {
		return conn
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	data := LocalReport{ID: hex.EncodeToString(nonce[:]), Target: d.Target, Network: d.Network, App: d.App, Identity: c.identity, Interface: d.Interface, Remote: d.Remote, DNS: d.DNS}
	if err != nil {
		data.Ended = true
		switch {
		case d.Interface == "":
			data.Failure = "interface"
		case d.DNS == "" && !isIPTarget(d.Target):
			data.Failure = "dns"
		default:
			data.Failure = "dial"
		}
		q.send(c, data)
		return conn
	}
	m := &measuredSocket{Conn: conn, traffic: q.traffic, end: make(chan struct{})}
	q.send(c, data)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
			case <-m.end:
				data.Ended = true
			}
			data.Up = m.up.Load()
			data.Down = m.down.Load()
			q.send(c, data)
			if data.Ended {
				return
			}
		}
	}()
	return m
}
func isIPTarget(target string) bool {
	host, _, _ := net.SplitHostPort(target)
	return net.ParseIP(host) != nil
}
func (c Client) sendLocal(batch []LocalReport) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	data, err := json.Marshal(batch)
	if err != nil {
		return
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return
	}
	defer conn.Close()
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+ServerName+"/v1/local-flows", bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MultiPassport/"+Version+" local")
	req.Close = true
	if req.Write(conn) != nil {
		return
	}
	if res, err := http.ReadResponse(bufio.NewReader(conn), req); err == nil {
		res.Body.Close()
	}
}
