package exits

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// SystemTransport requires a verified service binding without a pinned peer.
func (e Exit) SystemTransport() bool {
	return e.Type == "vpn" && strings.HasPrefix(e.AutoLink, "unit:") && validBinding(e.AutoLink) && e.HTTPProxy == "" && e.Peer == "" && !e.VerifyPeerLog && e.GatewayClient == "" && e.TrayExecutable == ""
}

// Chain starts at the physical network or an automatically routed tunnel.
// Groups are intentionally not legal transports.
func (c Config) Chain(id string) ([]string, error) {
	var path []string
	seen := map[string]bool{}
	for id != "" {
		if seen[id] {
			return nil, fmt.Errorf("цикл транспортов через %s", id)
		}
		e, ok := c.Exits[id]
		if !ok {
			return nil, fmt.Errorf("неизвестный транспорт %s", id)
		}
		seen[id] = true
		path = append(path, id)
		id = e.Transport
	}
	slices.Reverse(path)
	return path, nil
}

func (c Config) validateTransports() error {
	for id, e := range c.Exits {
		if e.GatewayHost != "" || e.GatewayClient != "" {
			// On a fresh installation NGate may already have a direct socket
			// without a managed gateway table. Still verify its owner, source and route.
			native := e.GatewayHost == "" && e.GatewayClient == NGateClient && e.Service == "ngatetun.service" && e.NMConnection == NGateConnection
			if c.Exits[e.Transport].Type != "physical" || !filepath.IsAbs(e.GatewayClient) || e.Peer != "" || (!native && !gatewayName(e.GatewayHost)) {
				return fmt.Errorf("%s: для шлюза нужны DNS-имя, путь к клиенту и физический транспорт", id)
			}
		}
		if e.Transport == "" {
			if e.Peer != "" || e.VerifyPeerLog || e.WiFiOnly || e.TrayExecutable != "" {
				return fmt.Errorf("%s: укажите транспорт", id)
			}
			continue
		}
		path, err := c.Chain(id)
		if err != nil {
			return err
		}
		parent := c.Exits[e.Transport]
		if (c.Exits[path[0]].Type != "physical" && !c.Exits[path[0]].SystemTransport()) || e.Type != "vpn" || e.HTTPProxy != "" ||
			e.Service == "" || (e.Device == "" && e.Address == "" && e.NMConnection == "" && e.AutoLink == "") ||
			(e.WiFiOnly && parent.Type != "physical") || (e.Peer != "" && !validIP(e.Peer)) ||
			(e.VerifyPeerLog && e.Peer == "") || (e.TrayExecutable != "" && !filepath.IsAbs(e.TrayExecutable)) {
			return fmt.Errorf("%s: проверьте цепочку, службу и привязку туннеля", id)
		}
	}
	return nil
}

func hop(id, device string, all []Link) string {
	for _, link := range all {
		if device == link.Device && link.WiFi {
			return "Wi-Fi (" + device + ")"
		}
	}
	return id + " (" + device + ")"
}

func (c Config) resolve(ctx context.Context, id string, all []Link) ([]string, []string, error) {
	return c.resolveWithParent(ctx, id, all, nil)
}

// Inventory retains the verified underlay independently of display labels.
func (c Config) resolveWithParent(ctx context.Context, id string, all []Link, parent *string) ([]string, []string, error) {
	e := c.Exits[id]
	if e.Transport == "" {
		devs, err := e.devices(ctx, all)
		if err == nil && e.NMConnection != "" {
			return devs, []string{hop(id, devs[0], all)}, nil
		}
		return devs, nil, err
	}
	parents, path, err := c.resolve(ctx, e.Transport, all)
	if err != nil {
		return nil, nil, fmt.Errorf("транспорт %s: %w", e.Transport, err)
	}
	devs, err := e.devices(ctx, all)
	if err != nil {
		return nil, nil, err
	}
	via, err := e.checkUnderlay(ctx, parents, all, true, c.gatewayTable(id), c.runtimePins(ctx, id)...)
	if err != nil {
		return nil, nil, err
	}
	if parent != nil {
		*parent = via
	}
	if len(path) == 0 {
		path = []string{hop(e.Transport, via, all)}
	}
	return devs, append(path, hop(id, devs[0], all)), nil
}

// Preflight validates the transport before asking the desktop client to connect.
func (c Config) Preflight(ctx context.Context, id string) error {
	e, ok := c.Exits[id]
	if !ok || e.Transport == "" {
		return fmt.Errorf("нет транспорта для %s", id)
	}
	all, err := links(ctx)
	if err != nil {
		return err
	}
	parents, _, err := c.resolve(ctx, e.Transport, all)
	if err != nil {
		return err
	}
	_, err = e.checkUnderlay(ctx, parents, all, false, "")
	return err
}

// VerifyTransport checks the active interface and its complete dependency
// chain without making the result depend on a particular HTTPS endpoint.
func (c Config) VerifyTransport(ctx context.Context, id string) error {
	if e, ok := c.Exits[id]; !ok || e.Type != "vpn" || e.Transport == "" {
		return fmt.Errorf("нет транспорта VPN для %s", id)
	}
	all, err := links(ctx)
	if err != nil {
		return err
	}
	_, _, err = c.resolve(ctx, id, all)
	return err
}

func (c Config) CheckPath(ctx context.Context, id string, path []string) error {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout())
	defer cancel()
	all, err := links(ctx)
	if err != nil {
		return err
	}
	_, current, err := c.resolve(ctx, id, all)
	if err != nil {
		return err
	}
	if !slices.Equal(current, path) {
		return fmt.Errorf("изменился путь через %s", id)
	}
	return nil
}

func (e Exit) checkUnderlay(ctx context.Context, parents []string, all []Link, connected bool, expectedTable string, pins ...gatewayPin) (string, error) {
	var allowed []string
	for _, l := range all {
		if slices.Contains(parents, l.Device) && (!e.WiFiOnly || l.WiFi) {
			allowed = append(allowed, l.Device)
		}
	}
	if len(allowed) == 0 {
		return "", fmt.Errorf("нет подходящего интерфейса транспорта %s", e.Transport)
	}
	if e.GatewayClient != "" {
		if !connected {
			return allowed[0], nil
		}
		return e.clientPath(ctx, allowed, all, expectedTable)
	}
	if e.Peer == "" {
		if !connected {
			return allowed[0], nil
		}
		// Request both protocols together so ss prints Netid and State.
		// A tunnel can retain only a connected UDP socket once idle TCP closes.
		out, err := exec.CommandContext(ctx, "ss", "-Hntu", "--cgroup").Output()
		if err != nil {
			return "", fmt.Errorf("сокеты %s: %w", e.Service, err)
		}
		dev, err := serviceDevice(string(out), e.Service, allowed, all)
		if err != nil && e.SystemTransport() {
			// Some VPNs use only an unconnected UDP socket. Check its route
			// in the current service invocation, never the default route.
			if raw, readErr := exec.CommandContext(ctx, "ss", "-Hntuae", "--cgroup").Output(); readErr == nil {
				if parent := connectedParent(ctx, string(raw), e.Service, all, allowed, pins); parent != "" {
					return parent, nil
				}
				if parent := datagramParent(ctx, string(raw), e.Service, allowed, pins, true); parent != "" {
					return parent, nil
				}
			}
			if parent := e.verifiedDesktop(ctx, all, allowed, pins, string(out)); parent != "" {
				return parent, nil
			}
		}
		return dev, err
	}
	if connected && e.VerifyPeerLog {
		// Do not expose peer keys in logs or command output.
		out, err := exec.CommandContext(ctx, "journalctl", "-b", "-u", e.Service, "-g", "Configuring peer .* via ", "-n", "1", "-o", "cat", "--no-pager").Output()
		if err != nil || !strings.HasSuffix(strings.TrimSpace(string(out)), " via "+e.Peer) {
			return "", fmt.Errorf("текущий шлюз %s не подтверждён журналом %s", e.Peer, e.Service)
		}
	}
	// No oif: a forced lookup would conceal policy routing through a different VPN.
	out, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "get", e.Peer, "ipproto", "udp", "uid", "0").Output()
	if err != nil {
		return "", fmt.Errorf("маршрут к %s: %w", e.Peer, err)
	}
	return peerDevice(out, allowed)
}

// Only these two cases are eligible for automatic desktop recovery.
// A failed inspection (e.g. missing helper) is not a missing interface.
func LostTunnel(err error) bool {
	return errors.Is(err, errNoDevice) || errors.Is(err, ErrUnconfirmedSocket)
}

var ErrUnconfirmedSocket = errors.New("нет подтверждённых подключений TCP или UDP")

var ErrPeerRoute = errors.New("маршрут к VPN-шлюзу не подтверждён")

func peerDevice(out []byte, allowed []string) (string, error) {
	var routes []route
	if err := json.Unmarshal(out, &routes); err != nil || len(routes) != 1 || !slices.Contains(allowed, routes[0].Device) {
		return "", fmt.Errorf("%w через %v", ErrPeerRoute, allowed)
	}
	return routes[0].Device, nil
}

// Check the service's established outbound sockets, not the default route of
// the proxy process. Missing, unbound or mixed physical paths are not proof.
func serviceDevice(out, service string, allowed []string, links []Link) (string, error) {
	device := ""
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || (f[0] != "tcp" && f[0] != "udp") || f[1] != "ESTAB" || f[6] != "cgroup:/system.slice/"+service {
			continue
		}
		remote, port, err := net.SplitHostPort(f[5])
		if err != nil {
			return "", err
		}
		ip := net.ParseIP(remote)
		if ip == nil || !ip.IsGlobalUnicast() || port == "*" || port == "0" {
			continue
		}
		host, _, err := net.SplitHostPort(f[4])
		if err != nil {
			return "", err
		}
		addr, dev, bound := strings.Cut(host, "%")
		valid := bound && slices.Contains(allowed, dev) && (device == "" || device == dev)
		if !valid || !slices.ContainsFunc(links, func(l Link) bool { return l.Device == dev && slices.Contains(l.Addresses, addr) }) {
			return "", fmt.Errorf("внешний сокет %s не привязан к %v", service, allowed)
		}
		device = dev
	}
	if device == "" {
		return "", fmt.Errorf("%w службы %s через %v", ErrUnconfirmedSocket, service, allowed)
	}
	return device, nil
}
