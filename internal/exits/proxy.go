package exits

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

// Check both the listener and the accepted socket. A different process may
// have acquired the port between inventory and dial.
func (e Exit) checkProxyOwner(ctx context.Context, peer string) error {
	_, port, err := net.SplitHostPort(e.HTTPProxy)
	if err != nil {
		return err
	}
	flags, filter := "-Hltn", "sport = :"+port
	if peer != "" {
		_, p, err := net.SplitHostPort(peer)
		if err != nil {
			return err
		}
		flags, filter = "-Htn", filter+" and dport = :"+p
	}
	out, err := exec.CommandContext(ctx, "ss", flags, "--cgroup", filter).Output()
	if err != nil {
		return fmt.Errorf("проверка владельца прокси %s: %w", e.HTTPProxy, err)
	}
	if !e.ownsSocket(string(out), peer) {
		return fmt.Errorf("не подтверждён прокси %s службы %s", e.HTTPProxy, e.Service)
	}
	return nil
}

func (e Exit) ownsSocket(output, peer string) bool {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[3] != e.HTTPProxy || fields[5] != "cgroup:/system.slice/"+e.Service {
			continue
		}
		if (peer == "" && fields[0] == "LISTEN") || (fields[0] == "ESTAB" && fields[4] == peer) {
			return true
		}
	}
	return false
}

func (e Exit) dialProxy(ctx context.Context, target string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", e.HTTPProxy)
	if err != nil {
		return nil, err
	}
	if err := e.checkProxyOwner(ctx, c.LocalAddr().String()); err != nil {
		c.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	tunnel, err := openTunnel(c, target)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return tunnel, nil
}

type proxyConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *proxyConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *proxyConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Close()
}

func openTunnel(conn net.Conn, target string) (net.Conn, error) {
	req := http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("прокси отклонил CONNECT: HTTP %d", resp.StatusCode)
	}
	return &proxyConn{Conn: conn, reader: reader}, nil
}
