package packet

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"multipassport.local/v2/internal/device"
)

// Replay every byte to the real server. Inspect only the public ClientHello
// for IP routing or to verify a system process's DNS mapping.
type peekConn struct {
	net.Conn
	in io.Reader
}

func (p peekConn) Read(b []byte) (int, error) { return p.in.Read(b) }
func (p peekConn) Write([]byte) (int, error)  { return 0, io.ErrClosedPipe }
func InspectHello(c net.Conn) (string, io.Reader) {
	var buf bytes.Buffer
	var name string
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	defer c.SetReadDeadline(time.Time{})
	reader := io.TeeReader(io.LimitReader(c, 64<<10), &buf)
	parser := tls.Server(peekConn{c, reader}, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if addr, err := device.Address(hello.ServerName + ":443"); err == nil {
			name = strings.TrimSuffix(addr, ":443")
		}
		return nil, errors.New("end of ClientHello")
	}})
	_ = parser.Handshake()
	return name, io.MultiReader(&buf, c)
}
