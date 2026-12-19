package exits

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

func (c Config) Revision() string {
	data, _ := json.Marshal(c)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

type Config struct {
	FirstRun       bool                    `json:"firstRun,omitempty"`
	SystemRoutes   []SystemRoute           `json:"systemRoutes,omitempty"`
	Health         map[string]HealthPolicy `json:"health,omitempty"`
	Routing        *Routing                `json:"routing,omitempty"`
	Rules          []Rule                  `json:"rules,omitempty"`
	TimeoutSeconds int                     `json:"timeoutSeconds"`
	Exits          map[string]Exit         `json:"exits"`
	Groups         map[string][]string     `json:"groups"`
}

type Exit struct {
	AutoLink       string   `json:"autoLink,omitempty"`
	Type           string   `json:"type"`
	Service        string   `json:"service,omitempty"`
	Address        string   `json:"address,omitempty"`
	Device         string   `json:"device,omitempty"`
	NMConnection   string   `json:"nmConnection,omitempty"`
	HTTPProxy      string   `json:"httpProxy,omitempty"`
	DNS            []string `json:"dns,omitempty"`
	Probe          string   `json:"probe"`
	Transport      string   `json:"transport,omitempty"`
	Peer           string   `json:"peer,omitempty"`
	GatewayHost    string   `json:"gatewayHost,omitempty"`
	GatewayClient  string   `json:"gatewayClient,omitempty"`
	VerifyPeerLog  bool     `json:"verifyPeerLog,omitempty"`
	WiFiOnly       bool     `json:"wifiOnly,omitempty"`
	TrayExecutable string   `json:"trayExecutable,omitempty"`
}

func (c Config) Timeout() time.Duration {
	return time.Duration(c.TimeoutSeconds) * time.Second
}

var identifier = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")

func Load(r io.Reader) (Config, error) {
	var c Config
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	if dec.Decode(new(any)) != io.EOF || len(c.Exits) == 0 || c.TimeoutSeconds < 1 || c.TimeoutSeconds > 30 {
		return c, fmt.Errorf("нужны выходы и тайм-аут от 1 до 30 секунд")
	}
	for id, e := range c.Exits {
		u, err := url.Parse(e.Probe)
		if !identifier.MatchString(id) || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return c, fmt.Errorf("проверьте имя и контрольный URL выхода %q", id)
		}
		switch e.Type {
		case "physical":
			if e.Address != "" || e.Service != "" || e.Device != "" {
				return c, fmt.Errorf("%s: физический выход определяется по маршрутам", id)
			}
		case "vpn":
			if (e.Device != "" && !identifier.MatchString(e.Device)) || (e.Service != "" && !identifier.MatchString(e.Service)) {
				return c, fmt.Errorf("%s: неверный интерфейс или служба", id)
			}
		default:
			return c, fmt.Errorf("%s: неизвестный тип выхода", id)
		}
		if e.AutoLink != "" && (!validBinding(e.AutoLink) || e.Type != "vpn" || e.Device != "" || e.Address != "" || e.NMConnection != "" || e.HTTPProxy != "" || e.Service != "" && e.AutoLink != "unit:"+e.Service) {
			return c, fmt.Errorf("%s: неверная автоматическая привязка", id)
		}
		if e.NMConnection != "" {
			if e.Type != "vpn" || e.Service == "" || e.Device != "" || e.HTTPProxy != "" ||
				strings.TrimSpace(e.NMConnection) == "" || strings.ContainsAny(e.NMConnection, "\r\n\x00") {
				return c, fmt.Errorf("%s: привязка NetworkManager требует службы VPN и несовместима с device и httpProxy", id)
			}
		}
		if e.HTTPProxy != "" {
			addr, err := netip.ParseAddrPort(e.HTTPProxy)
			if e.Type != "vpn" || e.Service == "" || err != nil || !addr.Addr().Is4() || !addr.Addr().IsLoopback() || addr.Port() == 0 {
				return c, fmt.Errorf("%s: для HTTP-прокси нужны служба VPN и локальный IPv4:порт", id)
			}
		}
		if e.Address != "" && !validIP(e.Address) {
			return c, fmt.Errorf("%s: неверный IPv4 туннеля", id)
		}
		for _, ip := range e.DNS {
			if !validIP(ip) {
				return c, fmt.Errorf("%s: неверный IPv4 DNS", id)
			}
		}
	}
	if c.Routing != nil {
		if err := c.validateRouting(); err != nil {
			return c, err
		}
	} else {
		for name, order := range c.Groups {
			_, collision := c.Exits[name]
			if !identifier.MatchString(name) || collision || len(order) == 0 {
				return c, fmt.Errorf("некорректная группа %q", name)
			}
			seen := map[string]bool{}
			for _, id := range order {
				if _, ok := c.Exits[id]; !ok || seen[id] {
					return c, fmt.Errorf("%s: неизвестный или повторный выход %s", name, id)
				}
				seen[id] = true
			}
		}
	}
	if err := c.validateRules(); err != nil {
		return c, err
	}
	if err := c.validateHealth(); err != nil {
		return c, err
	}
	if err := c.validateTransports(); err != nil {
		return c, err
	}
	return c, c.ValidateSystemRoutes()
}

func validIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast()
}
