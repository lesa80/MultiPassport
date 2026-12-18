package checks

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"multipassport.local/v2/internal/device"
)

func Sync(ctx context.Context, c device.Client, s device.Session, dir string, report device.Runtime) error {
	if len(s.Checks) > 8 || report.Ticket != "" || len(report.Results) > 0 {
		return errors.New("неверные параметры отчёта")
	}
	if report.Scope == "proxy" {
		report.Remote = device.ExternalEndpoint(c.Endpoint)
	}
	ticket, err := c.Report(ctx, report)
	if err != nil || ticket == "" {
		return err
	}
	network, _, extended := strings.Cut(ticket, ".")
	if !extended {
		network = "tcp4"
	}
	if !device.ValidNetwork(network) {
		return errors.New("неизвестный протокол")
	}
	report.Ticket = ticket
	report.Results = make([]device.CheckResult, len(s.Checks))
	var wg sync.WaitGroup
	for i, target := range s.Checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			report.Results[i] = Check(ctx, c, s, dir, target, network, extended)
		}()
	}
	wg.Wait()
	_, err = c.Report(ctx, report)
	return err
}

// Test the authenticated device path without issuing an application request.
func Check(ctx context.Context, c device.Client, s device.Session, dir, target, network string, extended bool) (result device.CheckResult) {
	start := time.Now()
	defer func() { result.Millis = time.Since(start).Milliseconds() }()
	result.Target = target
	if extended {
		result.Network = network
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || port != "443" || host == "" {
		result.Error = "Недопустимый адрес"
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	off, err := s.Disabled(dir)
	if err != nil {
		result.Error = err.Error()
		return
	}
	if t, local := s.LocalRule(target, "mpcapture", network, off); local && t.LocalInterface == "" {
		result.Error = "Группа выключена на устройстве"
		return
	}
	conn, d, err := c.OpenSelected(ctx, s, dir, target, "mpcapture", network)
	result.Exit, result.Interface, result.Remote, result.DNS = d.Exit, d.Interface, d.Remote, d.DNS
	if err != nil {
		result.Error = "Ошибка подключения к серверу или выходу"
		if d.Exit == "local" {
			result.Error = err.Error()
		}
		return
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if strings.HasPrefix(network, "udp") {
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := checkQUICMode(conn, d.Exit == "local"); err != nil {
			result.Error = err.Error()
		}
		return
	}
	upstream := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err = upstream.HandshakeContext(ctx); err != nil {
		var cert *tls.CertificateVerificationError
		switch {
		case errors.As(err, &cert):
			result.Error = "Сертификат сайта не подтверждён"
		case ctx.Err() != nil:
			result.Error = "Тайм-аут TLS"
		default:
			result.Error = "Ошибка TLS"
		}
	}
	return
}

// RFC 9000 sections 6 and 17.2.1. A reserved version solicits a
// Version Negotiation packet. Verify both echoed IDs, not just any reply.
func checkQUIC(conn net.Conn) error { return checkQUICMode(conn, false) }
func checkQUICMode(conn net.Conn, local bool) error {
	q := make([]byte, 1200)
	if _, err := rand.Read(q); err != nil {
		return err
	}
	q[0] = 0xc0
	binary.BigEndian.PutUint32(q[1:5], 0x1a2a3a4a)
	q[5], q[14] = 8, 8
	var err error
	if local {
		_, err = conn.Write(q)
	} else {
		err = device.WritePacket(conn, q)
	}
	if err != nil {
		return errors.New("ошибка отправки UDP")
	}
	b := make([]byte, device.MaxPacket)
	var n int
	if local {
		n, err = conn.Read(b)
	} else {
		n, err = device.ReadPacket(conn, b)
	}
	if err != nil {
		return errors.New("нет ответа QUIC")
	}
	if n < 27 || (n-23)%4 != 0 || b[0]&128 == 0 || binary.BigEndian.Uint32(b[1:5]) != 0 || !bytes.Equal(b[5:14], q[14:23]) || !bytes.Equal(b[14:23], q[5:14]) {
		return errors.New("неожиданный ответ QUIC")
	}
	return nil
}
