package exits

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// An absent entry means that this VPN is not monitored.
type HealthPolicy struct {
	Interval      int    `json:"interval"`
	Threshold     int    `json:"threshold"`
	Cooldown      int    `json:"cooldown"`
	AutoReconnect bool   `json:"autoReconnect"`
	ConfirmURL    string `json:"confirmURL"`
}

func healthHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || (u.Port() != "" && u.Port() != "443") {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !gatewayName(host) || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func (c Config) validateHealth() error {
	for id, p := range c.Health {
		e := c.Exits[id]
		if e.Type != "vpn" || e.Transport == "" || e.HTTPProxy != "" {
			return fmt.Errorf("%s — для проверки нужен туннель VPN с транспортом", id)
		}
		if p.AutoReconnect && (e.GatewayClient != "" || e.TrayExecutable == "" && !(e.SystemTransport() && e.Service != "" && e.AutoLink == "unit:"+e.Service)) {
			return fmt.Errorf("%s — доступно только ручное подключение", id)
		}
		if p.Interval < 15 || p.Interval > 3600 || p.Threshold < 2 || p.Threshold > 10 || p.Cooldown < 60 || p.Cooldown > 86400 {
			return fmt.Errorf("%s — интервал 15–3600 с, порог 2–10, пауза 60–86400 с", id)
		}
		host, confirm := healthHost(e.Probe), healthHost(p.ConfirmURL)
		if host == "" || p.ConfirmURL != "" && (confirm == "" || confirm == host) || p.AutoReconnect && confirm == "" {
			return fmt.Errorf("%s — укажите разные контрольные домены HTTPS на порту 443 без параметров и логина", id)
		}
	}
	return nil
}
