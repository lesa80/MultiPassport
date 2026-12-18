package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSHReturnValidation(t *testing.T) {
	c := &console{}
	for _, q := range []sshReturnCommand{{Action: "enable"}, {Action: "enable", Port: 65536}, {Action: "disable", Port: 22}, {Action: "reset"}, {Action: "status"}} {
		q.Revision = strings.Repeat("a", 64)
		_, err := c.changeSSHReturn(context.Background(), changes{SSHReturn: &q, Apply: true})
		if err == nil || strings.Contains(err.Error(), "нет связи") {
			t.Fatal(q, err)
		}
	}
	q := &sshReturnCommand{Action: "enable", Port: 22, Revision: strings.Repeat("b", 64)}
	for _, ch := range []changes{{SSHReturn: q}, {SSHReturn: q, Apply: true, Timeout: 3}} {
		if _, err := c.changeSSHReturn(context.Background(), ch); err == nil || !strings.Contains(err.Error(), "отдельно") {
			t.Fatal(err)
		}
	}
}

func TestSSHReturnAdminOnly(t *testing.T) {
	c := fixture(t)
	before := c.config().Revision()
	c.sshSocket = filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.sshSocket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(3 * time.Second))
	received := make(chan sshReturnCommand, 1)
	go func() {
		conn, e := ln.Accept()
		if e != nil {
			close(received)
			return
		}
		defer conn.Close()
		var q sshReturnCommand
		json.NewDecoder(conn).Decode(&q)
		received <- q
		json.NewEncoder(conn).Encode(sshReturnState{Configured: true, Active: true, Enabled: true, Port: q.Port, Revision: strings.Repeat("c", 64)})
	}()
	for _, role := range []string{roleClient, roleObserver, roleAdmin} {
		r := httptest.NewRequest("POST", "/api/config", strings.NewReader(`{"apply":true,"sshReturn":{"action":"enable","port":2222,"revision":"`+strings.Repeat("a", 64)+`"}}`))
		w := httptest.NewRecorder()
		c.panel(w, r, registration{Role: role}, true)
		if role != roleAdmin {
			if w.Code != 403 {
				t.Fatal(role, w.Code)
			}
			continue
		}
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":true`) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if q := <-received; q.Action != "enable" || q.Port != 2222 || c.config().Revision() != before {
		t.Fatal(q)
	}
}
