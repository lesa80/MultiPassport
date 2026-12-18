// A socket-activated process with CAP_NET_ADMIN. The caller can only select
// the pinned underlay or physical link for the single approved UDP peer.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/peerroute"
)

const pref = "8751"
const table = "51875"
const proto = "243"

func ip(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/usr/sbin/ip", append([]string{"-4", "-N"}, args...)...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip %v — %w %s", args, err, b)
	}
	return strings.TrimSpace(string(b)), nil
}

type policy struct {
	run              func(...string) (string, error)
	id, peer, marker string
	cfg              exits.Config
	active           bool
	current          exits.Link
}

func (p *policy) rule(op string) []string {
	return []string{"rule", op, "pref", pref, "iif", "lo", "to", p.peer + "/32", "uidrange", "0-0", "ipproto", "udp", "lookup", table, "protocol", proto}
}

func (p *policy) available() error {
	rules, err := p.run("rule", "show")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(rules, "\n") {
		if strings.HasPrefix(line, pref+":") || slices.Contains(strings.Fields(line), table) {
			return fmt.Errorf("приоритет %s или таблица %s заняты", pref, table)
		}
	}
	routes, err := p.run("route", "show", "table", "all")
	if err != nil {
		return err
	}
	if strings.Contains(routes, " table "+table+" ") {
		return fmt.Errorf("таблица %s занята", table)
	}
	return nil
}

func (p *policy) cleanup() error {
	data, err := os.ReadFile(p.marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || string(data) != p.peer {
		return errors.New("не подтверждено владение маршрутом")
	}
	// A transaction may have ended before adding the rule. Only remove the
	// exact selector and the private protocol for this single host.
	rules, err := p.run("rule", "show", "pref", pref)
	if err != nil {
		return err
	}
	if rules != "" {
		if _, err = p.run(p.rule("del")...); err != nil {
			return err
		}
	}
	routes, err := p.run("route", "show", "table", "all", "proto", proto)
	if err != nil {
		return err
	}
	if strings.Contains(routes, " table "+table+" ") {
		if _, err = p.run("route", "flush", "table", table, "proto", proto, "exact", p.peer+"/32"); err != nil {
			return err
		}
	}
	p.active = false
	p.current = exits.Link{}
	return os.Remove(p.marker)
}

func (p *policy) replace(l exits.Link) error {
	args := []string{"route", "replace", p.peer + "/32"}
	if l.Physical {
		args = append(args, "via", l.Gateway)
	}
	_, err := p.run(append(args, "dev", l.Device, "metric", "10", "table", table, "proto", proto)...)
	return err
}
func (p *policy) verified(l exits.Link) bool {
	out, err := p.run("route", "get", p.peer, "ipproto", "udp", "uid", "0")
	return err == nil && strings.Contains(" "+out+" ", " dev "+l.Device+" ") && strings.Contains(" "+out+" ", " table "+table+" ")
}

func (p *policy) install(l exits.Link) (err error) {
	first := !p.active
	if !first && p.current.Device == l.Device && p.current.Gateway == l.Gateway && p.verified(l) {
		return nil
	}
	if first {
		if err = p.available(); err != nil {
			return err
		}
		if err = os.WriteFile(p.marker, []byte(p.peer), 0600); err != nil {
			return err
		}
	}
	defer func() {
		if err != nil {
			if first {
				err = errors.Join(err, p.cleanup())
			} else {
				err = errors.Join(err, p.replace(p.current))
			}
		}
	}()
	if first {
		if _, err = p.run("route", "add", "unreachable", p.peer+"/32", "metric", "32000", "table", table, "proto", proto); err != nil {
			return err
		}
	}
	if err = p.replace(l); err != nil {
		return err
	}
	if first {
		if _, err = p.run(p.rule("add")...); err != nil {
			return err
		}
	}
	if !p.verified(l) {
		return errors.New("Linux не подтвердил выбранный маршрут UDP")
	}
	p.active = true
	p.current = l
	return nil
}

func (p *policy) authorize(q peerroute.Request) error {
	e, ok := p.cfg.Exits[q.Parent]
	if q.ID != p.id || q.Peer != p.peer || !ok || (e.Type != "physical" && (q.Parent != p.cfg.Exits[p.id].Transport || q.WiFiOnly)) {
		return errors.New("шлюз или транспорт не разрешён системной конфигурацией")
	}
	return nil
}
func (p *policy) handle(q peerroute.Request) (string, error) {
	if err := p.authorize(q); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	l, err := p.cfg.PeerLink(ctx, q.Parent, q.WiFiOnly)
	if err != nil {
		return "", err
	}
	if q.Preview {
		if !p.active {
			err = p.available()
		}
	} else {
		err = p.install(l)
	}
	return l.Device, err
}

func (p *policy) serve(conn net.Conn) {
	defer conn.Close()
	defer func() {
		if err := p.cleanup(); err != nil {
			log.Print(err)
		}
	}()
	reader := bufio.NewReader(conn)
	for {
		conn.SetDeadline(time.Now().Add(18 * time.Second))
		b, err := reader.ReadSlice('\n')
		if err != nil {
			return
		}
		var q peerroute.Request
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
			return
		}
		dev, err := p.handle(q)
		result := peerroute.Result{ID: p.id, Device: dev}
		if err != nil {
			result.Error = err.Error()
		}
		if json.NewEncoder(conn).Encode(result) != nil {
			return
		}
	}
}

func main() {
	id := flag.String("exit", "", "выход")
	file := flag.String("config", "", "системная конфигурация")
	cleanup := flag.Bool("cleanup", false, "снять временный маршрут")
	serve := flag.Bool("serve", false, "управлять маршрутом на время сеанса systemd")
	flag.Parse()
	f, err := os.Open(*file)
	if err != nil {
		log.Fatal(err)
	}
	c, err := exits.Load(f)
	f.Close()
	if err != nil {
		log.Fatal(err)
	}
	e := c.Exits[*id]
	if e.Type != "vpn" || e.Peer == "" || net.ParseIP(e.Peer).IsPrivate() || !e.VerifyPeerLog {
		log.Fatal("нужен проверяемый публичный IPv4 шлюза VPN")
	}
	dir := os.Getenv("RUNTIME_DIRECTORY")
	p := policy{ip, *id, e.Peer, filepath.Join(dir, "owner"), c, false, exits.Link{}}
	if !*serve && !*cleanup {
		if err = p.available(); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("UDP uid 0 → %s/32, приоритет %s, таблица %s\n", p.peer, pref, table)
		return
	}
	if !filepath.IsAbs(dir) {
		log.Fatal("нужна системная служба")
	}
	if *cleanup {
		if err = p.cleanup(); err != nil {
			log.Fatal(err)
		}
		return
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		log.Fatal(err)
	}
	p.serve(conn)
}
