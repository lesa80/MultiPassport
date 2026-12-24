package device

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

type OutletBytes struct {
	Down  int64  `json:"down"`
	Up    int64  `json:"up"`
	State string `json:"state,omitempty"`
}
type OutletSample struct {
	Millis int64                  `json:"millis"`
	Rows   map[string]OutletBytes `json:"rows"`
}

// One authenticated, cancellable channel. Never send an untrusted device ID.
func (c Client) WatchOutlets(ctx context.Context, emit func(OutletSample) error) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+ServerName+"/v1/traffic", nil)
	if err != nil {
		return err
	}
	req.Close = true
	req.Header.Set("User-Agent", "MultiPassport/"+Version+" traffic")
	if err = req.Write(conn); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("статистика недоступна: %d", resp.StatusCode)
	}
	lines := bufio.NewScanner(resp.Body)
	lines.Buffer(nil, 256<<10)
	for {
		if err = conn.SetReadDeadline(time.Now().Add(9 * time.Second)); err != nil {
			return err
		}
		if !lines.Scan() {
			return lines.Err()
		}
		var sample OutletSample
		if err = json.Unmarshal(lines.Bytes(), &sample); err != nil {
			return err
		}
		if err = emit(sample); err != nil {
			return err
		}
	}
}
