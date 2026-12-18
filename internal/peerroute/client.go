// Package peerroute leases one administrator-approved VPN endpoint route
// for the lifetime of a connection from the unprivileged proxy.
package peerroute

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"

	"multipassport.local/v2/internal/exits"
)

const Socket = "/run/multipassport-peer.sock"

type Request struct {
	ID       string `json:"id"`
	Parent   string `json:"transport"`
	Peer     string `json:"peer"`
	WiFiOnly bool   `json:"wifiOnly"`
	Preview  bool   `json:"preview"`
}
type Result struct {
	ID     string `json:"id"`
	Device string `json:"device,omitempty"`
	Error  string `json:"error,omitempty"`
}

type Client struct {
	ID     string
	mu     sync.Mutex
	conn   net.Conn
	reader *bufio.Reader
	status Result
}

func (c *Client) Status() Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}
func (c *Client) reset() {
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reset()
}
func (c *Client) Sync(cfg exits.Config, preview bool) (result Result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	result.ID = c.ID
	if !preview {
		defer func() { c.status = result }()
	}
	e := cfg.Exits[c.ID]
	q := Request{c.ID, e.Transport, e.Peer, e.WiFiOnly, preview}
	if c.conn == nil {
		conn, err := net.DialTimeout("unix", Socket, time.Second)
		if err != nil {
			result.Error = "Помощник маршрутов недоступен"
			return
		}
		c.conn = conn
		c.reader = bufio.NewReader(conn)
	}
	c.conn.SetDeadline(time.Now().Add(4 * time.Second))
	if err := json.NewEncoder(c.conn).Encode(q); err == nil {
		if line, err := c.reader.ReadSlice('\n'); err == nil && json.Unmarshal(line, &result) == nil && result.ID == c.ID && (result.Device != "" || result.Error != "") {
			return
		}
	}
	c.reset()
	return Result{ID: c.ID, Error: fmt.Sprintf("нет ответа помощника для %s", c.ID)}
}
