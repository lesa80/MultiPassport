package exits

import (
	"context"
	"encoding/json"
	"net"
	"os/exec"
	"slices"
	"strings"
)

// A graphical client can carry the encrypted TCP connection on behalf of
// the TUN owner. Require both ends of a named Unix stream and a unique PID.
// Enforcement also needs a matching active gateway pin for each socket.
func pairedClient(raw string, streams []string) string {
	pairs := map[string]string{}
	peers := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[0] != "u_str" || f[1] != "ESTAB" {
			continue
		}
		if slices.Contains(streams, f[5]) && f[4] != "*" && f[6] == "*" {
			pairs[f[5]] = f[7]
		}
		if !slices.Contains(streams, f[7]) || f[4] != "*" {
			continue
		}
		for _, match := range socketPID.FindAllStringSubmatch(line, -1) {
			key := f[7] + "/" + f[5]
			if peers[key] != "" && peers[key] != match[1] {
				return ""
			}
			peers[key] = match[1]
		}
	}
	pid := ""
	for a, b := range pairs {
		peer := peers[a+"/"+b]
		if peer == "" {
			continue
		}
		if pid != "" && peer != pid {
			return ""
		}
		pid = peer
	}
	return pid
}

func desktopParent(ctx context.Context, streams []string, all []Link, pins []gatewayPin) string {
	if len(streams) == 0 {
		return ""
	}
	raw, err := exec.CommandContext(ctx, "ss", "-Hxnp").Output()
	if err != nil {
		return ""
	}
	pid := pairedClient(string(raw), streams)
	if pid == "" {
		return ""
	}
	raw, err = exec.CommandContext(ctx, "ss", "-Hntp4", "state", "established").Output()
	if err != nil {
		return ""
	}
	found := ""
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.Contains(line, "pid="+pid+",") {
			continue
		}
		for _, match := range socketPID.FindAllStringSubmatch(line, -1) {
			if match[1] != pid {
				return ""
			}
		}
		host, port, _ := net.SplitHostPort(fields[2])
		remote, dport, _ := net.SplitHostPort(fields[3])
		if net.ParseIP(remote).IsLoopback() {
			continue
		}
		addr, bound, _ := strings.Cut(host, "%")
		count++
		if !validIP(addr) || !validIP(remote) || count > 8 {
			return ""
		}
		data, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "get", remote, "from", addr, "ipproto", "tcp", "sport", port, "dport", dport).Output()
		var routes []route
		if err != nil || json.Unmarshal(data, &routes) != nil || len(routes) != 1 {
			return ""
		}
		if pins != nil && !slices.ContainsFunc(pins, func(p gatewayPin) bool { return p.matches(remote, "tcp", dport, routes[0].Table) }) {
			return ""
		}
		dev := routes[0].Device
		if (bound != "" && bound != dev) || (found != "" && found != dev) || !slices.ContainsFunc(all, func(l Link) bool { return l.Device == dev && slices.Contains(l.Addresses, addr) }) {
			return ""
		}
		found = dev
	}
	return found
}
