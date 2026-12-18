// Command gateway owns only host routes in a reserved table. Run it under
// the system service with a root-owned config, never as part of the proxy.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"multipassport.local/v2/internal/exits"
)

const table = exits.GatewayTable
const priority = "8750"
const proto = "242"

var rule = []string{"pref", priority, "iif", "lo", "ipproto", "tcp", "dport", "443", "lookup", table, "protocol", proto}

func ip(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", append([]string{"-4", "-N"}, args...)...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip %v: %w %s", args, err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

func reserved() error {
	rules, err := ip("rule", "show")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(rules, "\n") {
		if strings.HasPrefix(line, priority+":") || slices.Contains(strings.Fields(line), table) {
			return fmt.Errorf("занято правило или таблица: %s", line)
		}
	}
	out, err := ip("route", "show", "table", "all")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(" "+line+" ", " table "+table+" ") {
			return fmt.Errorf("таблица %s занята", table)
		}
	}
	return nil
}

type policy struct {
	run    func(...string) (string, error)
	active bool
	owned  map[string]bool
}

func (p *policy) remove(peer string) error {
	// Both routes are reserved by this instance. Never flush a shared table.
	if p.owned[peer] {
		if _, err := p.run("route", "flush", "table", table, "proto", proto, "exact", peer+"/32"); err != nil {
			return err
		}
		delete(p.owned, peer)
	}
	return nil
}

func (p *policy) stop() {
	if p.active {
		if _, err := p.run(append([]string{"rule", "del"}, rule...)...); err != nil {
			log.Print(err)
		}
	}
	for peer := range p.owned {
		if err := p.remove(peer); err != nil {
			log.Print(err)
		}
	}
}

func (p *policy) update(link exits.Link, peers []string) error {
	for _, peer := range peers {
		if !p.owned[peer] {
			// Fall back to unreachable when the kernel withdraws a link.
			if _, err := p.run("route", "add", "unreachable", peer+"/32", "metric", "32000", "table", table, "proto", proto); err != nil {
				return err
			}
			p.owned[peer] = true
		}
		if _, err := p.run("route", "replace", peer+"/32", "via", link.Gateway, "dev", link.Device, "metric", "10", "table", table, "proto", proto); err != nil {
			return err
		}
	}
	if !p.active {
		if _, err := p.run(append([]string{"rule", "add"}, rule...)...); err != nil {
			return err
		}
		p.active = true
	}
	for peer := range p.owned {
		if !slices.Contains(peers, peer) {
			if err := p.remove(peer); err != nil {
				return err
			}
		}
	}
	return nil
}

func main() {
	config := flag.String("config", "", "профиль")
	id := flag.String("exit", "", "выход")
	apply := flag.Bool("apply", false, "поддерживать прямой маршрут к шлюзу")
	flag.Parse()
	file, err := os.Open(*config)
	if err != nil {
		log.Fatal(err)
	}
	c, err := exits.Load(file)
	file.Close()
	if err != nil {
		log.Fatal(err)
	}
	if c.Exits[*id].GatewayHost == "" {
		log.Fatal("нет шлюза в профиле")
	}
	if err := reserved(); err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	p := policy{run: ip, owned: map[string]bool{}}
	defer p.stop()
	var last string
	for ctx.Err() == nil {
		attempt, done := context.WithTimeout(ctx, c.Timeout())
		link, peers, err := c.GatewayPlan(attempt, *id)
		done()
		plan := fmt.Sprintf("%s %v via %s dev %s", c.Exits[*id].GatewayHost, peers, link.Gateway, link.Device)
		if !*apply {
			if err != nil {
				log.Fatal(err)
			}
			fmt.Println(plan)
			return
		}
		if err == nil && ctx.Err() == nil {
			err = p.update(link, peers)
		}
		if err != nil {
			plan = err.Error()
		}
		if plan != last {
			log.Print(plan)
			last = plan
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}
	}
}
