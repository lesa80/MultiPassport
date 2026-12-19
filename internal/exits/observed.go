package exits

import (
	"context"
	"encoding/json"
	"net"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Observations are not profile data. Only return interface names, the evidence
// type and the verified owner. Never return journal lines or peer addresses.
type Observation struct {
	Device   string `json:"device"`
	Unit     string `json:"unit,omitempty"`
	Parent   string `json:"parent,omitempty"`
	Source   string `json:"source,omitempty"`
	Medium   string `json:"medium,omitempty"`
	Mismatch bool   `json:"mismatch,omitempty"`
}

var invocationID = regexp.MustCompile("^[a-f0-9]{32}$")

func currentPeer(ctx context.Context, unit string) string {
	if !unitName.MatchString(unit) {
		return ""
	}
	raw, err := exec.CommandContext(ctx, "systemctl", "show", "--value", "-p", "InvocationID", "--", unit).Output()
	invocation := strings.TrimSpace(string(raw))
	if err != nil || !invocationID.MatchString(invocation) {
		return ""
	}
	raw, err = exec.CommandContext(ctx, "journalctl", "-b", "_SYSTEMD_INVOCATION_ID="+invocation, "-g", "Configuring peer .* via ", "-n", "1", "-o", "cat", "--no-pager").Output()
	if err != nil {
		return ""
	}
	return peerFromLog(string(raw))
}

func peerFromLog(line string) string {
	_, host, ok := strings.Cut(strings.TrimSpace(line), " via ")
	if !ok || !validIP(host) {
		return ""
	}
	return host
}

// For a wildcard UDP socket Linux does not expose the remote peer in ss.
// Require a unique source port and a peer from this service invocation.
// A connected, mixed or unbound external session must never be overridden.
func datagramRouteArgs(raw, unit string) []string {
	var args []string
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || !slices.Contains(f[6:], "cgroup:/system.slice/"+unit) {
			continue
		}
		if f[1] == "ESTAB" {
			host, _, _ := net.SplitHostPort(f[5])
			if !net.ParseIP(host).IsLoopback() {
				return nil
			}
		}
		if f[0] != "udp" || f[1] != "UNCONN" {
			continue
		}
		host, port, err := net.SplitHostPort(f[4])
		if err != nil || strings.Contains(host, ":") {
			continue
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if host != "0.0.0.0" || err != nil || n == 0 || args != nil {
			return nil
		}
		uid := "0"
		args = []string{"ipproto", "udp", "sport", port}
		for _, v := range f[6:] {
			if value, ok := strings.CutPrefix(v, "uid:"); ok {
				if _, err := strconv.ParseUint(value, 10, 32); err != nil {
					return nil
				}
				uid = value
			}
			if value, ok := strings.CutPrefix(v, "fwmark:"); ok {
				if _, err := strconv.ParseUint(value, 0, 32); err != nil {
					return nil
				}
				args = append(args, "mark", value)
			}
		}
		args = append(args, "uid", uid)
	}
	return args
}

func datagramParent(ctx context.Context, raw, unit string, allowed []string, pins []gatewayPin, strict bool) string {
	args := datagramRouteArgs(raw, unit)
	if len(args) == 0 {
		return ""
	}
	peer := currentPeer(ctx, unit)
	if peer == "" && len(pins) == 1 && pins[0].automatic && pins[0].proto == "udp" {
		peer = pins[0].host
	}
	if peer == "" {
		return ""
	}
	pin, ok := udpPin(pins, peer)
	if ok {
		args = append(args, "dport", pin.port)
	} else if len(pins) > 0 && (strict || slices.ContainsFunc(pins, func(p gatewayPin) bool { return p.automatic })) {
		// A portless lookup can report the default VPN while a narrow
		// reconnect rule is already routing this socket directly.
		return ""
	}
	out, err := exec.CommandContext(ctx, "ip", append([]string{"-j", "-4", "route", "get", peer}, args...)...).Output()
	if err != nil {
		return ""
	}
	if strict && ok {
		var rows []route
		if json.Unmarshal(out, &rows) != nil || len(rows) != 1 || !pin.matches(peer, "udp", pin.port, rows[0].Table) {
			return ""
		}
	}
	dev, _ := peerDevice(out, allowed)
	return dev
}

func observedOwner(dev string, all []Link, owners []TunnelOwner) string {
	for _, o := range owners {
		if o.Device == dev && unitName.MatchString(o.Unit) {
			if name, err := ownerDevice(o.Unit, owners, all); err == nil && name == dev {
				return o.Unit
			}
		}
	}
	return ""
}

func (c Config) Observe(ctx context.Context, states []State) {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	all, err := links(ctx)
	if err != nil {
		return
	}
	owners, _ := ReadOwners(ctx)
	var devices []string
	byName := map[string]Link{}
	for _, link := range all {
		devices = append(devices, link.Device)
		byName[link.Device] = link
	}
	raw, _ := exec.CommandContext(ctx, "ss", "-Hntuae", "--cgroup").Output()
	sockets := string(raw)
	var established strings.Builder
	for _, line := range strings.Split(sockets, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || f[1] != "ESTAB" {
			continue
		}
		for _, v := range f[6:] {
			if strings.HasPrefix(v, "cgroup:/system.slice/") {
				established.WriteString(strings.Join(f[:6], " ") + " " + v + "\n")
				break
			}
		}
	}
	current := map[string][]string{}
	for i := range states {
		s := &states[i]
		e := c.Exits[s.ID]
		if e.HTTPProxy != "" {
			continue
		}
		devs := s.Devices
		if len(devs) == 0 && s.Attached {
			devs, _ = e.interfaces(ctx, all)
		}
		if len(devs) == 0 {
			continue
		}
		dev := devs[0]
		l, ok := byName[dev]
		if !ok {
			continue
		}
		current[s.ID] = devs
		a := &Observation{Device: dev}
		s.Observed = a
		if l.Physical {
			a.Source = "system"
			a.Medium = "lan"
			if l.WiFi {
				a.Medium = "wifi"
			}
			continue
		}
		a.Unit = observedOwner(dev, all, owners)
		if e.Peer != "" && e.Service != "" && e.VerifyPeerLog {
			if dev, err := e.checkUnderlay(ctx, devices, all, true, ""); err == nil {
				a.Parent = dev
				a.Source = "kernel"
			}
		} else if e.GatewayClient != "" {
			a.Parent, _ = e.clientPath(ctx, devices, all, "")
		} else if a.Unit != "" {
			a.Parent, _ = serviceDevice(established.String(), a.Unit, devices, all)
			if a.Parent == "" {
				pins := c.runtimePins(ctx, s.ID)
				a.Parent = connectedParent(ctx, sockets, a.Unit, all, devices, pins)
				if a.Parent == "" {
					a.Parent = datagramParent(ctx, sockets, a.Unit, devices, pins, false)
				}
				if a.Parent != "" {
					a.Source = "kernel"
				}
			}
		}
		if a.Unit != "" && a.Parent == "" && e.GatewayClient == "" && e.Peer == "" && !strings.Contains(established.String(), "cgroup:/system.slice/"+a.Unit+"\n") {
			for _, owner := range owners {
				if owner.Device == dev && owner.Unit == a.Unit {
					a.Parent = desktopParent(ctx, owner.Streams, all, nil)
					if a.Parent != "" {
						a.Source = "desktop"
					}
				}
			}
		}
		if a.Parent != "" && a.Source == "" {
			a.Source = "socket"
		}
		if a.Parent != "" && byName[a.Parent].Physical {
			a.Medium = "lan"
			if byName[a.Parent].WiFi {
				a.Medium = "wifi"
			}
		}
	}
	for i := range states {
		s := &states[i]
		a := s.Observed
		e := c.Exits[s.ID]
		if a == nil || a.Parent == "" || e.Transport == "" {
			continue
		}
		a.Mismatch = !slices.Contains(current[e.Transport], a.Parent) || e.WiFiOnly && a.Medium != "wifi"
	}
}
