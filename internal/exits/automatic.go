package exits

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Detect an endpoint for one lease only. Never persist observed addresses.
type endpoint struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

func (p endpoint) valid() bool {
	if !validIP(p.Host) || p.Port < 1 || p.Port > 65535 || (p.Protocol != "tcp" && p.Protocol != "udp") {
		return false
	}
	ip := net.ParseIP(p.Host)
	if _, err := publicPeers([]net.IP{ip}); err != nil {
		return false
	}
	v := ip.To4()
	return !(v[0] == 198 && (v[1] == 18 || v[1] == 19))
}

func networkLookup(ctx context.Context, request, out any) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", fmt.Sprintf("/run/multipassport-network-%d.sock", os.Getuid()))
	if err != nil {
		return false
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	conn.SetDeadline(end)
	return json.NewEncoder(conn).Encode(request) == nil && json.NewDecoder(io.LimitReader(conn, 32768)).Decode(out) == nil
}

func socketEndpoint(remote, protocol string) endpoint {
	host, port, _ := net.SplitHostPort(remote)
	n, _ := strconv.Atoi(port)
	return endpoint{host, n, protocol}
}

// A desktop process must have a reciprocal IPC stream with the TUN owner.
// Do not infer a gateway from a process name or a port number.
func desktopEndpoint(raw, pid string) endpoint {
	if pid == "" {
		return endpoint{}
	}
	var one endpoint
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || !strings.Contains(line, "pid="+pid+",") {
			continue
		}
		for _, match := range socketPID.FindAllStringSubmatch(line, -1) {
			if match[1] != pid {
				return endpoint{}
			}
		}
		p := socketEndpoint(f[3], "tcp")
		if net.ParseIP(p.Host).IsLoopback() {
			continue
		}
		if !p.valid() || (one.Host != "" && one != p) {
			return endpoint{}
		}
		one = p
	}
	return one
}

type udpObservation struct {
	endpoint
	Idle bool `json:"idle"`
}

func (o udpObservation) confirm(peer string) endpoint {
	// Idle evidence also requires an independent matching peer in the
	// current service invocation. Never substitute a previous tunnel's host.
	if (o.Idle && peer == "") || (peer != "" && peer != o.Host) {
		return endpoint{}
	}
	return endpoint{Host: o.Host, Port: o.Port, Protocol: "udp"}
}

type udpLookup func(int, string) endpoint

// Refuse mixed transports, inbound TCP sockets and ambiguous peers. The UDP
// source port identifies a socket, never the remote port of the gateway.
func serviceEndpoint(raw, unit string, lookup udpLookup) (endpoint, bool) {
	var one endpoint
	var source int
	var inode string
	listeners := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && f[0] == "tcp" && f[1] == "LISTEN" {
			_, port, _ := net.SplitHostPort(f[4])
			listeners[port] = true
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || !slices.Contains(f[6:], "cgroup:/system.slice/"+unit) {
			continue
		}
		local, port, _ := net.SplitHostPort(f[4])
		if f[0] == "udp" && f[1] == "UNCONN" && local == "0.0.0.0" {
			if source != 0 {
				return endpoint{}, true
			}
			source, _ = strconv.Atoi(port)
			for _, field := range f[6:] {
				if s, ok := strings.CutPrefix(field, "ino:"); ok {
					inode = s
				}
			}
			if source <= 0 || inode == "" {
				return endpoint{}, true
			}
			continue
		}
		if f[1] != "ESTAB" || (f[0] == "tcp" && listeners[port]) {
			continue
		}
		p := socketEndpoint(f[5], f[0])
		if net.ParseIP(p.Host).IsLoopback() {
			continue
		}
		if !p.valid() || (one.Host != "" && one != p) {
			return endpoint{}, true
		}
		one = p
	}
	if source != 0 {
		if one.Host != "" {
			return endpoint{}, true
		}
		p := lookup(source, inode)
		if !p.valid() || p.Protocol != "udp" {
			return endpoint{}, true
		}
		return p, true
	}
	return one, one.Host != ""
}

// A missing tunnel and an ambiguous live endpoint are different states.
// Only the first permits a narrow, temporary reconnect route.
func (e Exit) automaticEndpoint(ctx context.Context, all []Link) (endpoint, bool) {
	owners, err := ReadOwners(ctx)
	if err != nil {
		return endpoint{}, false
	}
	dev, err := ownerDevice(e.Service, owners, all)
	if err != nil {
		return endpoint{}, !slices.ContainsFunc(owners, func(o TunnelOwner) bool {
			return o.Unit == e.Service && slices.ContainsFunc(all, func(l Link) bool { return l.Device == o.Device && l.Index == o.Index })
		})
	}
	return e.liveEndpoint(ctx, all, owners, dev), false
}

func (e Exit) liveEndpoint(ctx context.Context, all []Link, owners []TunnelOwner, dev string) endpoint {
	raw, err := exec.CommandContext(ctx, "ss", "-Hntuae4", "--cgroup").Output()
	if err != nil {
		return endpoint{}
	}
	p, seen := serviceEndpoint(string(raw), e.Service, func(source int, inode string) endpoint {
		var reply udpObservation
		if !networkLookup(ctx, map[string]any{"action": "udp", "source": source, "inode": inode}, &reply) {
			return endpoint{}
		}
		return reply.confirm(currentPeer(ctx, e.Service))
	})
	if !seen {
		for _, o := range owners {
			if o.Device != dev || o.Unit != e.Service || len(o.Streams) == 0 {
				continue
			}
			sockets, err := exec.CommandContext(ctx, "ss", "-Hxnp").Output()
			if err != nil {
				return endpoint{}
			}
			pid := pairedClient(string(sockets), o.Streams)
			if pid == "" {
				return endpoint{}
			}
			tcp, err := exec.CommandContext(ctx, "ss", "-Hntp4", "state", "established").Output()
			if err != nil {
				return endpoint{}
			}
			p = desktopEndpoint(string(tcp), pid)
		}
	}
	for _, l := range all {
		if slices.Contains(l.Addresses, p.Host) {
			return endpoint{}
		}
	}
	return p
}

// Verification uses the endpoint actually installed in the matching helper
// slot, never an unchecked hint from the wizard or an ephemeral profile copy.
func (c Config) runtimePins(ctx context.Context, id string) []gatewayPin {
	pins := c.transportPins(id)
	for i, r := range c.ActiveRoutes() {
		if !r.Auto || r.Exit != id {
			continue
		}
		var status struct {
			Rows []struct {
				Kind, Protocol, Waiting string
				Prepared                bool
				Port                    int
				Addresses               []string
			}
		}
		pin := gatewayPin{automatic: true, proto: "waiting", table: strconv.Itoa(51900 + i)}
		if networkLookup(ctx, map[string]string{"action": "status"}, &status) && len(status.Rows) == len(c.ActiveRoutes()) {
			row := status.Rows[i]
			if !row.Prepared && row.Kind == "gateway" && row.Waiting == "" && len(row.Addresses) == 1 {
				p := endpoint{row.Addresses[0], row.Port, row.Protocol}
				if p.valid() {
					pin.host, pin.proto, pin.port = p.Host, p.Protocol, strconv.Itoa(p.Port)
				}
			}
		}
		pins = append(pins, pin)
	}
	return pins
}

// A newly discovered endpoint must never break renewal of manual rules.
func suppressConflicts(routes []SystemRoute, targets []SystemTarget) {
	conflicts := make(map[int]bool)
	for i, t := range targets {
		if !routes[i].Auto || t.Kind != "gateway" {
			continue
		}
		for j, o := range targets {
			if i == j || (o.Prepared && !t.Prepared) || o.Protocol != t.Protocol || !(o.Kind == "peer" || o.Kind == "gateway" && o.Port == t.Port) {
				continue
			}
			for _, addr := range t.Addresses {
				if slices.Contains(o.Addresses, addr) {
					conflicts[i] = true
				}
			}
		}
	}
	for i := range conflicts {
		targets[i] = SystemTarget{Kind: "waiting"}
	}
}

// An established service socket may have no SO_BINDTODEVICE. Accept it
// only with the matching live source and the exact per-gateway table.
func connectedParent(ctx context.Context, raw, unit string, all []Link, allowed []string, pins []gatewayPin) string {
	if len(pins) != 1 || !pins[0].automatic || pins[0].host == "" {
		return ""
	}
	p := pins[0]
	found := ""
	count := 0
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || f[1] != "ESTAB" || !slices.Contains(f[6:], "cgroup:/system.slice/"+unit) {
			continue
		}
		host, port, err := net.SplitHostPort(f[5])
		if err != nil {
			return ""
		}
		if net.ParseIP(host).IsLoopback() {
			continue
		}
		count++
		if count > 8 || host != p.host || port != p.port || f[0] != p.proto {
			return ""
		}
		local, sport, err := net.SplitHostPort(f[4])
		addr, bound, _ := strings.Cut(local, "%")
		if err != nil || !validIP(addr) {
			return ""
		}
		args := []string{"-j", "-4", "route", "get", host, "from", addr, "ipproto", p.proto, "sport", sport, "dport", p.port}
		uid := "0"
		for _, field := range f[6:] {
			if v, ok := strings.CutPrefix(field, "uid:"); ok {
				uid = v
			}
			if v, ok := strings.CutPrefix(field, "fwmark:"); ok {
				if _, err := strconv.ParseUint(v, 0, 32); err != nil {
					return ""
				}
				args = append(args, "mark", v)
			}
		}
		if _, err := strconv.ParseUint(uid, 10, 32); err != nil {
			return ""
		}
		data, err := exec.CommandContext(ctx, "ip", append(args, "uid", uid)...).Output()
		var routes []route
		if err != nil || json.Unmarshal(data, &routes) != nil || len(routes) != 1 || routes[0].Table != p.table {
			return ""
		}
		dev := routes[0].Device
		if !slices.Contains(allowed, dev) || bound != "" && bound != dev || found != "" && found != dev || !slices.ContainsFunc(all, func(l Link) bool { return l.Device == dev && slices.Contains(l.Addresses, addr) }) {
			return ""
		}
		found = dev
	}
	return found
}
