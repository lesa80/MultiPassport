// mpclient never changes system routing. Its optional local CONNECT listener
// only accepts requests from a process of the same user on macOS.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"multipassport.local/v2/internal/clientupdate"
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/diagnostic"
)

// Only the opt-in preview build also checks for ad hoc macOS packages.
var updateChannel = "macos"

func main() {
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
func run() error {
	home, _ := os.UserHomeDir()
	dir := flag.String("dir", filepath.Join(home, "Library", "Application Support", "MultiPassport2"), "папка удостоверения и адреса")

	addr := flag.String("listen", "127.0.0.1:0", "локальный порт CONNECT")
	supervised := flag.Bool("supervised", false, "остановиться при завершении приложения")
	flag.Parse()
	if *supervised {
		parent := os.Getppid()
		if parent <= 1 {
			return errors.New("нет родительского процесса")
		}
		go func() {
			for range time.Tick(time.Second) {
				if os.Getppid() != parent {
					os.Exit(0)
				}
			}
		}()
	}
	root := *dir
	switch flag.Arg(0) {
	case "updates":
		build, err := strconv.Atoi(flag.Arg(1))
		if err != nil || build < 1 {
			return errors.New("укажите номер сборки")
		}
		return json.NewEncoder(os.Stdout).Encode(clientupdate.Check(updateChannel, build))
	case "paths":
		return json.NewEncoder(os.Stdout).Encode(device.ProbeNativePaths(context.Background(), root))
	case "catalog":
		return json.NewEncoder(os.Stdout).Encode(device.SavedServers(root))
	case "remove":
		return device.RemoveServer(root, flag.Arg(1))
	case "select":
		return device.SelectServer(root, flag.Arg(1))
	}
	*dir = device.SelectedDir(root)
	key := filepath.Join(*dir, "identity.pem")
	switch flag.Arg(0) {
	case "pair", "add", "replace", "invitation":
		data, err := io.ReadAll(io.LimitReader(os.Stdin, 513))
		if err != nil {
			return err
		}
		if flag.Arg(0) == "invitation" {
			addresses, err := device.InvitationAddresses(string(data))
			if err == nil {
				fmt.Println(addresses)
			}
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if flag.Arg(0) == "add" {
			return device.AddServer(ctx, root, string(data), nil)
		}
		return device.Pair(ctx, *dir, string(data), flag.Arg(0) == "replace")
	case "init", "init-server":
		if err := device.Generate(key, flag.Arg(0) == "init-server"); err != nil {
			return err
		}
		fallthrough
	case "public":
		cert, err := device.Public(key)
		if err == nil {
			_, err = os.Stdout.Write(cert)
		}
		return err
	case "traffic", "policy", "sync", "status", "probe-server", "check", "serve", "panel", "ssh-stdio":
	default:
		return errors.New("mpclient [-dir каталог] [-listen 127.0.0.1:порт] init | public | pair | replace | updates сборка | catalog | paths | add | select ID | remove ID | probe-server адрес | status | check домен:порт | serve | panel | ssh-stdio внешний-порт")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if flag.Arg(0) == "probe-server" {
		if flag.NArg() != 2 {
			return errors.New("укажите адрес сервера")
		}
		c, s, err := device.ProbeAddress(ctx, *dir, flag.Arg(1))
		if err != nil {
			return err
		}
		path := "Локально"
		if device.ExternalEndpoint(c.Endpoint) {
			path = "Удалённо"
		}
		fmt.Printf("%s · %s · mTLS · %s\n", path, c.Endpoint, s.Device)
		return nil
	}
	c, s, err := device.Connect(ctx, *dir, "proxy", nil, nil)
	if err != nil {
		return err
	}
	out := json.NewEncoder(os.Stdout)
	switch flag.Arg(0) {
	case "traffic":
		return c.WatchOutlets(ctx, func(s device.OutletSample) error { return out.Encode(s) })
	case "ssh-stdio":
		if flag.NArg() != 2 {
			return errors.New("укажите внешний порт SSH сервера")
		}
		return sshStdio(ctx, c, s, flag.Arg(1))
	case "panel":
		if device.ExternalEndpoint(c.Endpoint) && !s.ExternalPanel {
			return errors.New("вход в панель извне выключен в настройках устройства")
		}
		return servePanel(ctx, c)

	case "sync":
		if err := syncRuntime(ctx, c, s, *dir); err != nil {
			return err
		}
		fallthrough
	case "policy":
		if s.Settings == nil && !s.TUNEnabled() {
			s.Settings = &device.ClientSettings{Scope: "proxy", Proxy: true}
		}
		if s.Settings == nil {
			return out.Encode(nil)
		}
		return out.Encode(struct {
			*device.ClientSettings
			Binding      string                `json:"binding"`
			Groups       []device.Group        `json:"groups,omitempty"`
			DefaultQueue []string              `json:"defaultQueue,omitempty"`
			QueueOnly    bool                  `json:"queueOnly"`
			QueueGroups  []string              `json:"queueGroups"`
			Outside      []device.OutsideGroup `json:"outside,omitempty"`
		}{s.Settings, s.Revision, s.Groups, s.DefaultQueue, s.QueueOnly, s.QueueGroups, s.Outside})
	case "status":
		return out.Encode(s)
	case "check":
		conn, d, err := c.OpenSelected(ctx, s, *dir, flag.Arg(1), "mpclient", "tcp4")
		if err != nil {
			return err
		}
		defer conn.Close()
		if err = out.Encode(d); err != nil {
			return err
		}
		_, p, _ := net.SplitHostPort(d.Target)
		if p == "443" {
			ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			first := true
			steps, status, err := diagnostic.Follow(ctx, "https://"+d.Target+"/", func(req *http.Request, target string, step *diagnostic.Step) (*http.Response, error) {
				stream, route := conn, d
				if !first {
					var dialErr error
					stream, route, dialErr = c.OpenSelected(req.Context(), s, *dir, target, "mpclient", "tcp4")
					if dialErr != nil {
						return nil, dialErr
					}
					defer stream.Close()
				}
				first = false
				step.Exit, step.Device, step.Remote, step.DNS = route.Exit, route.Interface, route.Remote, route.DNS
				stream.SetDeadline(time.Now().Add(12 * time.Second))
				return diagnostic.Exchange(req, stream)
			})
			report := map[string]any{"method": "GET", "steps": steps}
			if err == nil {
				report["http"], report["tls"] = status, "ok"
			} else {
				report["error"] = err.Error()
			}
			if encodeErr := out.Encode(report); encodeErr != nil {
				return encodeErr
			}
			return err
		}
		return nil
	}
	a, err := net.ResolveTCPAddr("tcp4", *addr)
	if err != nil || a.IP.String() != "127.0.0.1" {
		return errors.New("допустим только 127.0.0.1")
	}
	ln, err := net.ListenTCP("tcp4", a)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	emit := func(v any) { mu.Lock(); defer mu.Unlock(); out.Encode(v) }
	// Keep the loopback port stable across network changes. Existing flows
	// retain their original transport. New flows take the verified pair.
	type upstream struct {
		client  device.Client
		session device.Session
	}
	flows := device.GroupFlows{Dir: *dir}
	var current atomic.Pointer[upstream]
	current.Store(&upstream{c, s})
	slots := make(chan struct{}, 64)
	srv := http.Server{ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 4096, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.RequestURI != r.Host || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
			http.Error(w, "только CONNECT", 400)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "лимит", 429)
			return
		}
		owner := device.Owner(r.RemoteAddr, ln.Addr().String())
		app := owner.Name
		if app == "" {
			http.Error(w, "нет владельца соединения", 403)
			return
		}
		active := current.Load()
		flow, d, err := flows.Open(r.Context(), active.client.WithIdentity(owner.Identity), active.session, r.Host, app, "tcp4", nil)
		if err != nil {
			emit(map[string]any{"flow": d.Flow, "target": d.Target, "app": app, "error": err.Error()})
			http.Error(w, err.Error(), 502)
			return
		}
		defer flow.Close()
		local, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer local.Close()
		if !flow.Attach(local) {
			return
		}
		if _, err = io.WriteString(local, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		emit(d)
		device.Relay(local, b.Reader, flow.Remote)
	})}
	go func() { <-ctx.Done(); srv.Close() }()
	networkChanged := make(chan os.Signal, 1)
	if *supervised {
		signal.Notify(networkChanged, syscall.SIGUSR1)
		defer signal.Stop(networkChanged)
	}
	emit(map[string]any{"listen": ln.Addr().String(), "server": c.Endpoint, "device": s.Device, "targets": s.Targets})
	if *supervised {
		go func() {
			last := s.RulesRevision
			nextDiscovery := time.Now().Add(30 * time.Second)
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				active := current.Load()
				select {
				case <-ctx.Done():
					return
				case <-networkChanged:
					// Immediately reselect and authenticate the upstream.
				case <-ticker.C:
					poll, cancel := context.WithTimeout(ctx, 4*time.Second)
					next, e := active.client.Session(poll)
					cancel()
					if e == nil && next.Revision == active.session.Revision && (!device.ExternalEndpoint(active.client.Endpoint) || time.Now().Before(nextDiscovery)) {
						if next.RulesRevision != last {
							current.Store(&upstream{active.client, next})
							emit(map[string]any{"targets": next.Targets})
							last = next.RulesRevision
						}
						continue
					}
				}
				nextDiscovery = time.Now().Add(30 * time.Second)
				probe, stop := context.WithTimeout(ctx, 12*time.Second)
				candidate, session, err := device.Connect(probe, *dir, "proxy", nil, nil)
				stop()
				if err != nil {
					continue
				}
				current.Store(&upstream{candidate, session})
				last = session.RulesRevision
				emit(map[string]any{"listen": ln.Addr().String(), "server": candidate.Endpoint, "external": device.ExternalEndpoint(candidate.Endpoint), "device": session.Device, "targets": session.Targets})
			}
		}()
	}
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("локальный вход: %w", err)
}
