package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"multipassport.local/v2/internal/device"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"multipassport.local/v2/internal/control"
	"multipassport.local/v2/internal/exits"
	"multipassport.local/v2/internal/peerroute"
)

type server struct {
	*console
}

type peerKey struct{}

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.serve(w, r, s.config())
}
func (s server) serve(w http.ResponseWriter, r *http.Request, cfg exits.Config) {
	if r.Method == http.MethodGet && r.URL.Path == "/v1/exits" {
		ctx, cancel := context.WithTimeout(r.Context(), cfg.Timeout())
		defer cancel()
		states, err := cfg.Inventory(ctx)
		if err != nil {
			http.Error(w, err.Error(), 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-MP-Revision", cfg.Revision())
		json.NewEncoder(w).Encode(states)
		return
	}
	if r.Method != http.MethodConnect {
		http.NotFound(w, r)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	number, portErr := strconv.Atoi(port)
	if err != nil || host == "" || portErr != nil || number < 1 || number > 65535 || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "нужно назначение host:port", 400)
		return
	}
	order, rule, sharedQueue := cfg.SelectRoute(r.Header.Get("X-MP-Via"), r.Host)
	who, _ := r.Context().Value(peerKey{}).(string)
	f, _ := r.Context().Value(requestKey{}).(*remoteFlow)
	if f != nil {
		sharedQueue = f.grant.fallback || f.grant.inheritQueue
		order, rule = append([]string{f.grant.Via}, f.grant.FallbackGroups...), f.Rule
		who = f.deviceName + " · " + f.App + " · " + f.Flow
	}
	via := order[0]
	row := s.history.begin(r.Host, via, who, rule)
	s.history.Lock()
	if len(order) > 1 {
		row.GroupOrder = order
	}
	if f != nil {
		row.Network = f.Network
		row.Source, row.Application, row.AppIdentity = f.deviceName, f.App, f.identity
		if ip, _, _ := net.SplitHostPort(r.RemoteAddr); externalSource(ip) {
			row.ExternalIP = ip
		}
		if !f.grant.fallback {
			row.Condition = strings.TrimSuffix(f.grant.Address, ":0")
			if f.grant.AppOnly() {
				row.Condition = "Любой адрес" + row.Condition
			}
			if f.grant.App != "" {
				row.Condition += " · " + f.grant.App
			}
		}
	}
	s.history.Unlock()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var client net.Conn
	defer func() {
		if client != nil {
			client.Close()
		}
	}()
	var fromClient *bufio.Reader
	var response *bufio.Reader
	var initial []byte
	var retried int64
	var web bool
	var check exits.CheckConnection
	udp := f != nil && strings.HasPrefix(f.Network, "udp")
	if !udp && sharedQueue && len(order) > 1 {
		check = func(conn net.Conn, route exits.Result) error {
			if client == nil {
				var err error
				client, fromClient, err = acknowledge(w, f, route, row.DNS)
				if err != nil {
					cancel()
					return err
				}
				fromClient = bufio.NewReaderSize(fromClient, maxOpening)
				client.SetReadDeadline(time.Now().Add(time.Second))
				initial = opening(fromClient)
				client.SetReadDeadline(time.Time{})
				if len(initial) == 0 {
					return nil
				}
				// Save only the replayable opening. Bytes following it stay buffered.
				initial = bytes.Clone(initial)
				web = browserHTTPS(client, initial, host, port)
				fromClient.Discard(len(initial))
			}
			if len(route.Path) > 0 && s.guard != nil {
				defer s.guard.watch(conn, route)()
			}
			attempt, stop := context.WithTimeout(ctx, cfg.Timeout())
			defer stop()
			// Exclude prior replay attempts from the final path.
			retried = row.Up
			reply, err := awaitOpening(attempt, conn, counter{conn, &s.history, row, false}, initial, cfg.Timeout())
			if err != nil {
				return err
			}
			if web && route.Group != order[len(order)-1] {
				if err := s.sites.check(attempt, host, route); err != nil {
					return err
				}
			}
			response = reply
			return nil
		}
	}
	var probe *exits.FamilyProbe
	if f != nil && f.grant.fallback && strings.HasSuffix(f.Network, "4") && net.ParseIP(host) == nil && r.Header.Get("X-MP-DNS-Family") == "ipv4" {
		probe = &exits.FamilyProbe{}
		ctx = probe.Context(ctx)
	}
	ctx = s.queueHealth.Context(ctx)
	upstream, result, err := cfg.ConnectChecked(exits.ObserveDNS(ctx, func(ip string) { s.history.Lock(); row.DNS = ip; s.history.Unlock() }), order, r.Host, check)
	s.history.Lock()
	row.retried = retried
	row.Result = result
	row.DialMS = time.Now().UnixMilli() - row.Start
	s.history.Unlock()
	defer func() { s.history.finish(row, err) }()
	if err != nil {
		if client == nil && probe.IPv6Only(ctx, host) {
			err = errors.New("Только IPv6 · у домена есть AAAA, но нет адреса IPv4 на доступных выходах")
			w.Header().Set("X-MP-DNS-Family", "ipv6-only")
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		log.Printf("назначение=%q очередь=%q ошибка=%q", r.Host, strings.Join(order, " → "), err)
		if client != nil {
			return
		}
		if f != nil {
			if r.Header.Get(device.StageHeader) != "" {
				w.Header().Set(device.StageHeader, "exhausted")
			}
			http.Error(w, "нет подключения через "+strings.Join(order, " → "), 502)
			return
		}
		http.Error(w, err.Error(), 502)
		return
	}
	defer upstream.Close()
	if len(result.Path) > 0 && s.guard != nil {
		defer s.guard.watch(upstream, result)()
	}
	if client == nil {
		client, fromClient, err = acknowledge(w, f, result, row.DNS)
		if err != nil {
			return
		}
	}
	info, _ := json.Marshal(result)
	log.Printf("назначение=%q очередь=%q результат=%s", r.Host, via, info)
	if udp {
		err = device.RelayPackets(client, fromClient, upstream, func(down bool, n int) { s.history.record(row, down, n) })
		return
	}
	var fromServer io.Reader = upstream
	if response != nil {
		fromServer = response
	}
	// The reader can already contain tunneled bytes following the CONNECT headers.
	done := make(chan struct{}, 2)
	copyHalf := func(dst net.Conn, src io.Reader) {
		_, err := io.Copy(counter{dst, &s.history, row, dst == client}, src)
		if err != nil {
			upstream.Close()
			client.Close()
		} else if half, ok := dst.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(upstream, fromClient)
	go copyHalf(client, fromServer)
	<-done
	deadline := time.Now().Add(30 * time.Second)
	client.SetDeadline(deadline)
	upstream.SetDeadline(deadline)
	<-done
}

// systemctl start must only return once mpctl can connect to the socket.
func notifyReady() error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	conn, err := net.Dial("unixgram", path)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}

func main() {
	path := flag.String("config", "deploy/server.example.json", "конфигурация выходов")
	export := flag.Bool("export-routing", false, "вывести перенесённый профиль JSON без записи и запуска")
	labels := flag.String("labels", "", "JSON с названиями для переноса")
	check := flag.Bool("check", false, "проверить конфигурацию и завершить работу")
	peerID := flag.String("route-peer", "", "управлять маршрутом к проверяемому UDP-шлюзу VPN")
	standalone := flag.String("clients", "", "вход для новых устройств, частный IPv4:порт")
	var profiles []string
	flag.Func("device", "JSON привязки устройства mTLS, можно повторять", func(path string) error { profiles = append(profiles, path); return nil })
	flag.Parse()
	file, err := os.Open(*path)
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := exits.Load(file)
	file.Close()
	if err != nil {
		log.Fatal(err)
	}
	if *export {
		var names map[string]string
		if *labels != "" {
			b, err := os.ReadFile(*labels)
			if err != nil {
				log.Fatal(err)
			}
			if err = json.Unmarshal(b, &names); err != nil {
				log.Fatal(err)
			}
		}
		b, err := json.Marshal(cfg.Migrate(names).Workspace())
		if err != nil {
			log.Fatal(err)
		}
		cfg, err = exits.Load(bytes.NewReader(b))
		if err != nil {
			log.Fatal(err)
		}
	}
	var devices []enrollment
	for _, path := range profiles {
		e, err := loadEnrollment(path)
		if err != nil {
			log.Fatal(err)
		}
		devices = append(devices, e)
	}
	clients, registered, err := loadClients(*path, cfg, profiles, devices, *standalone, *check || *export)
	if err != nil {
		log.Fatal(err)
	}
	if err := checkPair(cfg, *peerID); err != nil {
		log.Fatal(err)
	}
	if *peerID != "" {
		e := cfg.Exits[*peerID]
		if e.Type != "vpn" || !e.VerifyPeerLog || e.Peer == "" || e.Transport == "" {
			log.Fatal("Для управления маршрутом нужен VPN с проверяемым шлюзом и транспортом")
		}
	}
	if *export {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(cfg); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *check {
		log.Printf("Конфигурация корректна. Интерфейсов %d, подключений %d.", len(cfg.Exits), len(cfg.Groups))
		return
	}
	syscall.Umask(0077)
	socket := control.Socket()
	if err := os.MkdirAll(filepath.Dir(socket), 0700); err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	guard := &pathGuard{active: make(map[net.Conn]exits.Result)}
	panel, err := newConsole(cfg, *path, guard)
	if err != nil {
		log.Fatal(err)
	}
	web, err := net.Listen("unix", filepath.Join(filepath.Dir(socket), "web.sock"))
	if err != nil {
		log.Fatal(err)
	}
	defer web.Close()
	ui := http.Server{Handler: panel, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	httpd := http.Server{Handler: server{panel}, ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, peerKey{}, localProcess(c))
	}, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	panel.devices = registered
	panel.clients = clients
	finishStats := panel.startStats(ctx)
	defer func() { stop(); finishStats() }()
	if *peerID != "" {
		client := &peerroute.Client{ID: *peerID}
		panel.route = client
		panel.peerID = *peerID
		defer client.Close()
		if res := client.Sync(cfg, false); res.Error != "" {
			log.Print(res.Error)
		}
		go panel.maintainPeer(ctx)
	}
	if *standalone != "" {
		profiles = append(profiles, "")
		devices = append(devices, enrollment{Listen: *standalone})
	}
	for i, profile := range profiles {
		l, srv, e := deviceListener(profile, devices[i], panel)
		if e != nil {
			log.Fatalf("Вход для %s недоступен: %v", devices[i].Device, e)
		} else {
			go func() { <-ctx.Done(); srv.Close() }()
			go func() {
				if err := srv.Serve(l); err != nil && err != http.ErrServerClosed {
					log.Print(err)
				}
			}()
		}
	}
	go panel.maintainNetwork(ctx)
	go panel.runDesktop(ctx)
	healthDone := make(chan struct{})
	go func() { defer close(healthDone); panel.runHealth(ctx) }()
	go checkReleases(ctx)
	go guard.run(ctx, panel.config)
	go func() {
		if err := ui.Serve(web); err != nil && err != http.ErrServerClosed {
			log.Print(err)
			stop()
		}
	}()
	go func() { <-ctx.Done(); ui.Close(); httpd.Close() }()
	if err := notifyReady(); err != nil {
		listener.Close()
		log.Fatal(err)
	}
	if err := httpd.Serve(listener); err != http.ErrServerClosed {
		log.Print(err)
	}
	stop()
	<-healthDone
}
