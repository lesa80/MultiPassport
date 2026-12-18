package device

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

func Load(dir string) (Client, error) {
	data, err := os.ReadFile(filepath.Join(dir, "endpoint"))
	if err != nil {
		return Client{}, err
	}
	ep, err := netip.ParseAddrPort(strings.TrimSpace(string(data)))
	if err != nil || !ep.Addr().Is4() || (!ep.Addr().IsPrivate() && !ExternalIPv4(ep.Addr())) || ep.Port() < 1024 {
		return Client{}, errors.New("нужен IPv4:порт сервера")
	}
	cfg, err := TLS(filepath.Join(dir, "identity.pem"), filepath.Join(dir, "server.crt"), false)
	return Client{serverDir: dir, Endpoint: ep.String(), TLS: cfg}, err
}

// Owner looks up the exact connected socket in the current user's processes.
// A source port alone is insufficient when sockets are reused.
type Process struct {
	Name     string
	Identity *AppIdentity
}

func Owner(src, dst string) Process {
	return socketOwner("TCP", src, dst)
}
func UDPOwner(src, dst string) Process {
	return socketOwner("UDP", src, dst)
}
func socketOwner(network, src, dst string) Process {
	started := time.Now()
	_, port, err := net.SplitHostPort(src)
	if err != nil {
		return Process{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	data, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "+c", "0", "-a", "-u", strconv.Itoa(os.Getuid()), "-i"+network+":"+port, "-Fpcn").Output()
	if err != nil {
		return Process{}
	}
	name, pid := owner(string(data), src+"->"+dst)
	// sendto sockets do not have a fixed peer. Accept only a single owner.
	if name == "" && network == "UDP" {
		name, pid = owner(string(data), src, "*:"+port, "[::]:"+port, "0.0.0.0:"+port)
	}
	return Process{Name: name, Identity: SignedApp(pid, started)}
}
func owner(data string, pairs ...string) (string, int) {
	var name, found, pid, who string
	for _, line := range strings.Split(data, "\n") {
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			name = ""
			pid = line[1:]
		case 'c':
			name = line[1:]
		case 'n':
			if slices.Contains(pairs, line[1:]) && name != "" {
				if who != "" && who != pid {
					return "", 0
				}
				found = name
				who = pid
			}
		}
	}
	n, err := strconv.Atoi(who)
	if err != nil || n <= 0 {
		return "", 0
	}
	return found, n
}
func Relay(client net.Conn, reader io.Reader, server net.Conn) {
	done := make(chan struct{}, 2)
	copyHalf := func(dst net.Conn, src io.Reader) {
		if _, err := io.Copy(dst, src); err != nil {
			client.Close()
			server.Close()
		} else if h, ok := dst.(interface{ CloseWrite() error }); ok {
			h.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(server, reader)
	go copyHalf(client, server)
	<-done
	end := time.Now().Add(30 * time.Second)
	client.SetDeadline(end)
	server.SetDeadline(end)
	<-done
}
