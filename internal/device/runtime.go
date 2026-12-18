package device

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// An absent policy leaves an existing installation's preferences intact.
type ClientSettings struct {
	UDP     string `json:"udp,omitempty"`
	IPv6    bool   `json:"ipv6,omitempty"`
	Scope   string `json:"scope"`
	Recover bool   `json:"recover"`
	Proxy   bool   `json:"proxy"`
	Resume  bool   `json:"resume"`
}

// AndroidStats contains only counters, no UID list, battery level or package inventory.
type AndroidStats struct {
	Signed   uint64       `json:"signed"`
	Unsigned uint64       `json:"unsigned"`
	Missing  uint64       `json:"missing"`
	Hidden   uint64       `json:"hidden"`
	Shared   uint64       `json:"shared"`
	Sleep    *SleepSample `json:"sleep,omitempty"`
}

type SleepSample struct {
	Seconds    uint64  `json:"seconds"`
	Active     bool    `json:"active"`
	Drop       *uint64 `json:"drop,omitempty"`
	Bytes      *uint64 `json:"bytes,omitempty"`
	Reconnects uint64  `json:"reconnects"`
	Gap        uint64  `json:"gap"`
}

type Runtime struct {
	Android   *AndroidStats `json:"android,omitempty"`
	UDP       string        `json:"udp,omitempty"`
	IPv6      bool          `json:"ipv6,omitempty"`
	Scope     string        `json:"scope"`
	Recover   bool          `json:"recover"`
	Resume    bool          `json:"resume"`
	Interface string        `json:"interface"`
	Domains   int           `json:"domains"`
	ProxyPort uint16        `json:"proxyPort"`
	Started   int64         `json:"started"`
	Build     string        `json:"build"`
	Remote    bool          `json:"remote"`
	DNS       bool          `json:"dns"`
	State     string        `json:"state"`
	Ticket    string        `json:"ticket,omitempty"`
	Results   []CheckResult `json:"results,omitempty"`
}

type CheckResult struct {
	Skipped   string `json:"skipped,omitempty"`
	Network   string `json:"network,omitempty"`
	Target    string `json:"target"`
	Exit      string `json:"exit"`
	Interface string `json:"interface"`
	Remote    string `json:"remote"`
	DNS       string `json:"dns"`
	Millis    int64  `json:"millis"`
	Error     string `json:"error,omitempty"`
}

// Send only operational values, never settings files or raw log lines.
func (c Client) Report(ctx context.Context, r Runtime) (string, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+ServerName+"/v1/runtime", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "MultiPassport/"+Version+" runtime")
	req.Header.Set("Content-Type", "application/json")
	req.Close = true
	if err = req.Write(conn); err != nil {
		return "", err
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", fmt.Errorf("отчёт отклонён: %s", res.Status)
	}
	var reply struct{ Ticket string }
	err = json.NewDecoder(io.LimitReader(res.Body, 1024)).Decode(&reply)
	return reply.Ticket, err
}
