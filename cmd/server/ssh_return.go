package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

type sshReturnCommand struct {
	Action   string `json:"action"`
	Port     int    `json:"port,omitempty"`
	Revision string `json:"revision,omitempty"`
}

type sshReturnState struct {
	Available  bool   `json:"available"`
	Configured bool   `json:"configured"`
	Enabled    bool   `json:"enabled"`
	Active     bool   `json:"active"`
	Port       int    `json:"port,omitempty"`
	Interface  string `json:"interface,omitempty"`
	Address    string `json:"address,omitempty"`
	Gateway    string `json:"gateway,omitempty"`
	Revision   string `json:"revision,omitempty"`
	Error      string `json:"error,omitempty"`
	Failure    string `json:"failure,omitempty"`
}

// Use the existing authenticated /api/config channel so existing panel
// bridges can administer this setting without a client upgrade.
func (c *console) changeSSHReturn(ctx context.Context, ch changes) (sshReturnState, error) {
	q := ch.SSHReturn
	if !ch.Apply || q == nil || !revisionPattern.MatchString(q.Revision) ||
		ch.Revision != "" || ch.Reviewed != "" || ch.Timeout != 0 || ch.Groups != nil || ch.Routing != nil ||
		ch.Probes != nil || ch.Rules != nil || ch.Transports != nil || ch.Health != nil {
		return sshReturnState{}, errors.New("подтвердите изменение SSH отдельно от настроек прокси")
	}
	switch q.Action {
	case "enable":
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, r := range c.cfg.SystemRoutes {
			if r.Kind == "return" && r.Protocol == "tcp" && r.Port == q.Port {
				return sshReturnState{}, errors.New("порт уже занят системным маршрутом")
			}
		}
		if q.Port < 1 || q.Port > 65535 {
			return sshReturnState{}, errors.New("укажите локальный порт SSH от 1 до 65535")
		}
	case "disable", "remove":
		if q.Port != 0 {
			return sshReturnState{}, errors.New("порт нужен только при включении маршрута SSH")
		}
	default:
		return sshReturnState{}, errors.New("неизвестное действие SSH")
	}
	return c.sshRequest(ctx, *q)
}

func (c *console) sshStatus(ctx context.Context) sshReturnState {
	state, err := c.sshRequest(ctx, sshReturnCommand{Action: "status"})
	if err != nil {
		return sshReturnState{Error: err.Error()}
	}
	return state
}

func (c *console) sshRequest(ctx context.Context, q sshReturnCommand) (sshReturnState, error) {
	var state sshReturnState
	path := c.sshSocket
	if path == "" {
		path = "/run/multipassport-ssh-return.sock"
	}
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return state, errors.New("нет связи с помощником обратного маршрута SSH")
	}
	defer conn.Close()
	timeout := 20 * time.Second
	if q.Action == "status" {
		timeout = 2 * time.Second
	}
	conn.SetDeadline(time.Now().Add(timeout))
	if err = json.NewEncoder(conn).Encode(q); err != nil {
		return state, errors.New("не удалось передать запрос помощнику SSH")
	}
	if err = json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&state); err != nil {
		return sshReturnState{}, errors.New("нет ответа помощника SSH. Обновите состояние перед повтором")
	}
	if state.Failure != "" {
		return sshReturnState{}, errors.New(state.Failure)
	}
	if !revisionPattern.MatchString(state.Revision) {
		return sshReturnState{}, errors.New("неверный ответ помощника SSH")
	}
	state.Available = true
	return state, nil
}
