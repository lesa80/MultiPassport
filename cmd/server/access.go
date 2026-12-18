package main

import (
	"crypto/x509"
	"multipassport.local/v2/internal/device"
	"net/http"
	"strings"
	"time"
)

const (
	roleClient   = "client"
	roleObserver = "observer"
	roleAdmin    = "admin"
)

func validRole(role string) bool {
	return role == roleAdmin || role == roleObserver || role == roleClient
}

func activeAdmin(r registration) bool {
	if r.Blocked || r.Removed || r.Role != roleAdmin {
		return false
	}
	cert, err := x509.ParseCertificate(r.Certificate)
	return err == nil && time.Now().Before(cert.NotAfter) && !time.Now().Before(cert.NotBefore)
}

// Only called after clientHandler verifies the current registration, exact
// certificate, source permission and listener on this request.
func (c *console) devicePanel(w http.ResponseWriter, req *http.Request, actor registration) {
	panelHeaders(w)
	if !validRole(actor.Role) || req.Host != device.ServerName || req.Method != "GET" && req.Method != "POST" ||
		req.RequestURI != req.URL.Path || !strings.HasPrefix(req.URL.Path, "/v1/panel/") || req.Header.Get("Origin") != "" {
		http.Error(w, "Доступ запрещён", 403)
		return
	}
	r := req.Clone(req.Context())
	r.URL.Path = strings.TrimPrefix(r.URL.Path, "/v1/panel")
	c.panel(w, r, actor, true)
}

// Build read-only responses from a whitelist. Never serialize the full
// administrator state, client registry or global counters for a reader.
func (c *console) readerState(r registration) map[string]any {
	events := c.history.snapshot()["events"].([]event)
	view := map[string]any{"host": c.hostname}
	if r.Role == roleObserver {
		cfg := c.config().Migrate(nil)
		view["routing"] = cfg.Routing
		view["groups"] = cfg.Groups
		view["rules"] = cfg.Rules
	} else {
		own := []event{}
		for _, e := range events {
			if e.Source == r.ID && r.ID != "" {
				own = append(own, e)
			}
		}
		events = own
	}
	view["history"] = map[string]any{"events": events}
	return view
}
