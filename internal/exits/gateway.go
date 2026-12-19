package exits

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

const NGateConnection = "NGate VPN Tunnel ({device})"
const NGateClient = "/opt/cprongate/ngateclient"
const GatewayTable = "51874"

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
var socketPID = regexp.MustCompile(`pid=([0-9]+),`)

func gatewayName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// GatewayPlan resolves the public endpoint through the selected physical
// link, even while the corporate DNS returns an internal address.
func (c Config) GatewayPlan(ctx context.Context, id string) (Link, []string, error) {
	e := c.Exits[id]
	if e.GatewayHost == "" {
		return Link{}, nil, fmt.Errorf("для %s не указан шлюз", id)
	}
	all, err := links(ctx)
	if err != nil {
		return Link{}, nil, err
	}
	parent := c.Exits[e.Transport]
	devs, err := parent.devices(ctx, all)
	if err != nil {
		return Link{}, nil, err
	}
	dev, err := e.checkUnderlay(ctx, devs, all, false, "")
	if err != nil {
		return Link{}, nil, err
	}
	for _, l := range all {
		if l.Device != dev || !l.Physical || !validIP(l.Gateway) {
			continue
		}
		ips, err := parent.resolveIPv4(ctx, dev, e.GatewayHost)
		if err != nil {
			return l, nil, err
		}
		addresses, err := publicPeers(ips)
		return l, addresses, err
	}
	return Link{}, nil, fmt.Errorf("нет физического шлюза для %s", dev)
}

func publicPeers(ips []net.IP) ([]string, error) {
	var peers []string
	for _, ip := range ips {
		v := ip.To4()
		if v == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || v[0] == 0 || v[0] >= 240 || (v[0] == 100 && v[1]&192 == 64) {
			return nil, fmt.Errorf("DNS шлюза вернул непубличный адрес %s", ip)
		}
		if !slices.Contains(peers, ip.String()) {
			peers = append(peers, ip.String())
		}
	}
	if len(peers) == 0 || len(peers) > 16 {
		return nil, fmt.Errorf("неожиданное количество адресов шлюза")
	}
	slices.Sort(peers)
	return peers, nil
}

// The graphical VPN client owns the outer TCP socket, not its TUN service.
// Verify both the source on the established socket and the unforced route.
func (e Exit) clientPath(ctx context.Context, allowed []string, all []Link, expectedTable string) (string, error) {
	data, err := exec.CommandContext(ctx, "ss", "-Hntp4", "state", "established", "dport", "=", "443").Output()
	if err != nil {
		return "", err
	}
	return establishedPath(string(data), allowed, all, func(pid string) bool {
		exe, err := os.Readlink("/proc/" + pid + "/exe")
		return err == nil && exe == e.GatewayClient
	}, func(host, port, remote string) (string, error) {
		out, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "get", remote, "from", host, "ipproto", "tcp", "sport", port, "dport", "443").Output()
		if err != nil {
			return "", err
		}
		var routes []struct {
			Table  string `json:"table"`
			Device string `json:"dev"`
		}
		// With a managed gateway the dedicated table is mandatory.
		// Otherwise establishedPath still checks both the source and physical NIC.
		if json.Unmarshal(out, &routes) != nil || len(routes) != 1 || (expectedTable != "" && routes[0].Table != expectedTable) {
			return "", fmt.Errorf("нет прямого маршрута MultiPassport к %s", remote)
		}
		return routes[0].Device, nil
	})
}
func establishedPath(data string, allowed []string, all []Link, owns func(string) bool, lookup func(string, string, string) (string, error)) (string, error) {
	device := ""
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		pid := socketPID.FindStringSubmatch(line)
		if len(pid) != 2 || !owns(pid[1]) {
			continue
		}
		local, port, err := net.SplitHostPort(f[2])
		if err != nil {
			return "", err
		}
		local, _, _ = strings.Cut(local, "%")
		remote, _, err := net.SplitHostPort(f[3])
		if err != nil {
			return "", err
		}
		if net.ParseIP(remote).IsLoopback() {
			continue
		}
		dev, err := lookup(local, port, remote)
		if err != nil {
			return "", err
		}
		if !slices.Contains(allowed, dev) || (device != "" && device != dev) || !slices.ContainsFunc(all, func(l Link) bool { return l.Physical && l.Device == dev && slices.Contains(l.Addresses, local) }) {
			return "", fmt.Errorf("клиент VPN подключён не напрямую, требуется переподключение")
		}
		device = dev
	}
	if device == "" {
		return "", fmt.Errorf("нет прямого TCP-соединения клиента со шлюзом")
	}
	return device, nil
}
