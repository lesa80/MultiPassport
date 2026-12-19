package exits

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
)

type Link struct {
	Index     int      `json:"-"`
	Device    string   `json:"device"`
	Addresses []string `json:"addresses"`
	Physical  bool     `json:"physical"`
	WiFi      bool     `json:"wifi"`
	Metric    int      `json:"metric"`
	Gateway   string   `json:"gateway,omitempty"`
}

type State struct {
	ParentDevice string       `json:"-"`
	LinkIndex    int          `json:"-"`
	Observed     *Observation `json:"observed,omitempty"`
	Attached     bool         `json:"attached,omitempty"`
	ID           string       `json:"id"`
	Probe        string       `json:"probe"`
	Devices      []string     `json:"devices,omitempty"`
	Error        string       `json:"error,omitempty"`
	Path         []string     `json:"path,omitempty"`
}

type route struct {
	Table   string   `json:"table"`
	Device  string   `json:"dev"`
	Metric  int      `json:"metric"`
	Gateway string   `json:"gateway"`
	Flags   []string `json:"flags"`
}

func links(ctx context.Context) ([]Link, error) {
	data, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "show", "table", "main", "default").Output()
	if err != nil {
		return nil, fmt.Errorf("маршруты Linux: %w", err)
	}
	var routes []route
	if err = json.Unmarshal(data, &routes); err != nil {
		return nil, err
	}
	metrics := map[string]route{}
	for _, r := range routes {
		if slices.Contains(r.Flags, "linkdown") {
			continue
		}
		if old, ok := metrics[r.Device]; !ok || r.Metric < old.Metric {
			metrics[r.Device] = r
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var result []Link
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		_, err := os.Stat(filepath.Join("/sys/class/net", iface.Name, "device"))
		link := Link{Index: iface.Index, Device: iface.Name, Physical: err == nil}
		if link.Physical {
			_, wifiErr := os.Stat(filepath.Join("/sys/class/net", iface.Name, "wireless"))
			link.WiFi = wifiErr == nil
			metric, ok := metrics[iface.Name]
			if !ok || iface.Flags&net.FlagRunning == 0 {
				continue
			}
			link.Metric, link.Gateway = metric.Metric, metric.Gateway
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addresses {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && ip.To4() != nil && ip.IsGlobalUnicast() {
				link.Addresses = append(link.Addresses, ip.String())
			}
		}
		if len(link.Addresses) > 0 {
			result = append(result, link)
		}
	}
	return result, nil
}

var errNoDevice = errors.New("нет активного интерфейса")

func (e Exit) WaitDisconnected() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	all, err := links(ctx)
	if err != nil {
		return err
	}
	_, err = e.interfaces(ctx, all)
	if errors.Is(err, errNoDevice) {
		return nil
	}
	return fmt.Errorf("интерфейс %s ещё активен", e.Service)
}

func selectLinks(e Exit, all []Link) ([]string, error) {
	if e.Type == "vpn" && e.Device == "" && e.Address == "" {
		return nil, errors.New("привязка VPN не настроена")
	}
	var matches []Link
	for _, link := range all {
		if link.Physical != (e.Type == "physical") {
			continue
		}
		if e.Device != "" && link.Device != e.Device {
			continue
		}
		if e.Address != "" && !slices.Contains(link.Addresses, e.Address) {
			continue
		}
		matches = append(matches, link)
	}
	if len(matches) == 0 {
		return nil, errNoDevice
	}
	if e.Type == "vpn" && len(matches) != 1 {
		return nil, errors.New("неоднозначная привязка VPN")
	}
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].Metric < matches[j].Metric })
	devices := make([]string, len(matches))
	for i, link := range matches {
		devices[i] = link.Device
	}
	return devices, nil
}

func (e Exit) interfaces(ctx context.Context, all []Link) ([]string, error) {
	if e.AutoLink != "" {
		name, err := autoDevice(ctx, e.AutoLink, all)
		if err != nil {
			return nil, err
		}
		e.Device = name
	}
	if e.NMConnection != "" {
		cmd := exec.CommandContext(ctx, "nmcli", "-t", "--escape", "no", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status")
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("NetworkManager: %w", err)
		}
		e.Device, err = networkManagerDevice(string(out), e.NMConnection)
		if err != nil {
			return nil, err
		}
	}
	return selectLinks(e, all)
}

func networkManagerDevice(status, pattern string) (string, error) {
	var device string
	for _, line := range strings.Split(status, "\n") {
		fields := strings.SplitN(line, ":", 4)
		if len(fields) != 4 || fields[0] == "" || fields[1] != "tun" || fields[2] != "connected" {
			continue
		}
		if fields[3] != strings.ReplaceAll(pattern, "{device}", fields[0]) {
			continue
		}
		if device != "" {
			return "", fmt.Errorf("несколько активных туннелей NetworkManager для %q", pattern)
		}
		device = fields[0]
	}
	if device == "" {
		return "", errNoDevice
	}
	return device, nil
}

func (e Exit) devices(ctx context.Context, all []Link) ([]string, error) {
	if e.Service != "" && exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", e.Service).Run() != nil {
		return nil, fmt.Errorf("служба %s недоступна", e.Service)
	}
	if e.HTTPProxy == "" {
		return e.interfaces(ctx, all)
	}
	if e.Address != "" || e.Device != "" {
		devices, err := selectLinks(e, all)
		if !errors.Is(err, errNoDevice) {
			return devices, err
		}
	}
	if err := e.checkProxyOwner(ctx, ""); err != nil {
		return nil, err
	}
	return []string{"http://" + e.HTTPProxy}, nil
}

func (c Config) Inventory(ctx context.Context) ([]State, error) {
	all, err := links(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]State, 0, len(c.Exits))
	for id, e := range c.Exits {
		state := State{ID: id, Probe: e.Probe}
		devices, path, err := c.resolveWithParent(ctx, id, all, &state.ParentDevice)
		state.Path = path
		if err != nil {
			state.Error = err.Error()
			// A tunnel may be up while its configured parent is unavailable.
			if e.Type == "vpn" && e.Transport != "" {
				_, probeErr := e.interfaces(ctx, all)
				state.Attached = probeErr == nil
			}
		} else {
			state.Devices = devices
			for _, link := range all {
				if len(devices) > 0 && link.Device == devices[0] {
					state.LinkIndex = link.Index
					break
				}
			}
		}
		result = append(result, state)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func (e Exit) Servers(ctx context.Context, device string) ([]string, error) {
	if len(e.DNS) > 0 {
		return e.DNS, nil
	}
	cmd := exec.CommandContext(ctx, "resolvectl", "dns", device)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if out, err := cmd.Output(); err == nil {
		_, values, _ := strings.Cut(string(out), ":")
		if servers := dnsIPv4(values); len(servers) > 0 {
			return servers, nil
		}
	}
	// A VPN can withdraw Wi-Fi DNS from resolved while NetworkManager
	// still holds the lease. Only consult the selected physical device.
	if e.Type == "physical" {
		nm := exec.CommandContext(ctx, "nmcli", "-g", "IP4.DNS", "device", "show", device)
		if out, err := nm.Output(); err == nil {
			if servers := dnsIPv4(string(out)); len(servers) > 0 {
				return servers, nil
			}
		}
	}
	return nil, fmt.Errorf("нет IPv4 DNS для %s", device)
}

func dnsIPv4(values string) []string {
	var servers []string
	for _, s := range strings.Fields(strings.ReplaceAll(values, "|", " ")) {
		if validIP(s) && !slices.Contains(servers, s) {
			servers = append(servers, s)
		}
	}
	return servers
}

// Pin device connections before listen(2) so even the SYN-ACK follows the
// ingress interface instead of a VPN policy route. Accepted sockets inherit it.
func ListenDevice(address string) (net.Listener, error) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || !endpoint.Addr().Is4() || endpoint.Addr().IsUnspecified() {
		return nil, fmt.Errorf("нужен конкретный IPv4 и порт для входа устройств: %s", address)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var owner string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err != nil || p.Addr().Unmap() != endpoint.Addr() {
				continue
			}
			if owner != "" {
				return nil, fmt.Errorf("адрес %s назначен нескольким интерфейсам", endpoint.Addr())
			}
			owner = iface.Name
			break
		}
	}
	if owner == "" {
		return nil, fmt.Errorf("нет активного интерфейса с адресом %s", endpoint.Addr())
	}
	lc := net.ListenConfig{Control: bindDevice(owner)}
	return lc.Listen(context.Background(), "tcp4", address)
}

func bindDevice(device string) func(string, string, syscall.RawConn) error {
	return func(network, address string, raw syscall.RawConn) error {
		var bindErr error
		err := raw.Control(func(fd uintptr) {
			bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
		})
		if err != nil {
			return err
		}
		return bindErr
	}
}

// Bind both resolution and the final socket. A failed bind must stop this attempt.
func boundDialer(device string) net.Dialer {
	return net.Dialer{Control: bindDevice(device)}
}

func (e Exit) dial(ctx context.Context, device, target string) (net.Conn, error) {
	network, _ := ctx.Value(networkKey{}).(string)
	if network == "" {
		network = "tcp4"
	}
	if e.HTTPProxy != "" && device == "http://"+e.HTTPProxy {
		if network != "tcp4" {
			return nil, errors.New("прокси не поддерживает выбранный протокол")
		}
		if ctx.Value(filterKey{}) != nil {
			return nil, errors.New("выход без проверки целевого IP запрещён")
		}
		return e.dialProxy(ctx, target)
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	dialer := boundDialer(device)
	if ip := net.ParseIP(host); ip != nil {
		if err := checkIP(ctx, ip); err != nil {
			return nil, err
		}
		return dialer.DialContext(ctx, network, target)
	}
	addresses, err := e.resolveIP(ctx, device, host, "ip"+network[3:])
	if err != nil {
		return nil, err
	}
	var last error
	for _, ip := range addresses {
		if err := checkIP(ctx, ip); err != nil {
			last = err
			continue
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

type dnsObserverKey struct{}

// ObserveDNS reports only the resolver actually contacted by this lookup.
func ObserveDNS(ctx context.Context, observe func(string)) context.Context {
	return context.WithValue(ctx, dnsObserverKey{}, observe)
}

func (e Exit) resolveIPv4(ctx context.Context, device, host string) ([]net.IP, error) {
	return e.resolveIP(ctx, device, host, "ip4")
}

type networkKey struct{}

func WithNetwork(ctx context.Context, network string) context.Context {
	return context.WithValue(ctx, networkKey{}, network)
}
func (e Exit) resolveIP(ctx context.Context, device, host, family string) ([]net.IP, error) {
	dialer := boundDialer(device)
	servers, err := e.Servers(ctx, device)
	if err != nil {
		return nil, err
	}
	// A trailing dot suppresses search domains from the host's resolver.
	var last error
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if observe, ok := ctx.Value(dnsObserverKey{}).(func(string)); ok {
			observe(server)
		}
		addresses, err := retryLookup(ctx, func(index int) bool {
			if len(servers) != 1 {
				return false
			}
			link, err := net.InterfaceByName(device)
			if err != nil || link.Index != index {
				return false
			}
			current, err := e.Servers(ctx, device)
			return err == nil && slices.Equal(current, servers)
		}, func() ([]net.IP, error) {
			return lookupDNS(ctx, &dialer, net.JoinHostPort(server, "53"), strings.TrimSuffix(host, ".")+".", family)
		})
		if probe, ok := ctx.Value(familyProbeKey{}).(*FamilyProbe); ok && family == "ip4" {
			probe.observe(device, server, err)
		}
		if err != nil {
			last = fmt.Errorf("DNS %s: %w", server, err)
			continue
		}
		if len(addresses) > 0 {
			return addresses, nil
		}
	}
	if last == nil {
		last = errors.New("нет адреса " + family)
	}
	return nil, last
}

// PhysicalMedia reports only links eligible for routing in the main table.
func PhysicalMedia(ctx context.Context) map[string]string {
	links, _ := links(ctx)
	result := map[string]string{}
	for _, l := range links {
		if !l.Physical {
			continue
		}
		result[l.Device] = "lan"
		if l.WiFi {
			result[l.Device] = "wifi"
		}
	}
	return result
}

// CanProbeHTTPS restricts anonymous reachability checks to public web
// endpoints. Never probe a proxy itself or a private destination.
func (r Result) CanProbeHTTPS(host string) bool {
	addr, err := netip.ParseAddrPort(r.Remote)
	return err == nil && addr.Port() == 443 && (addressFilter{}).allows(addr.Addr()) &&
		gatewayName(host) && r.Device != "" && !strings.HasPrefix(r.Device, "http://")
}

// DialHTTPSProbe pins the check to the original peer, even if DNS rotates.
func (r Result) DialHTTPSProbe(ctx context.Context, network, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || port != "443" || !r.CanProbeHTTPS(host) {
		return nil, errors.New("недопустимый адрес проверки HTTPS")
	}
	ip, _, _ := net.SplitHostPort(r.Remote)
	if err := checkIP(ctx, net.ParseIP(ip)); err != nil {
		return nil, err
	}
	dialer := boundDialer(r.Device)
	return dialer.DialContext(ctx, "tcp", r.Remote)
}
