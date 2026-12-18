package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"multipassport.local/v2/internal/exits"
)

// CONNECT has to be acknowledged before the client sends its handshake.
// The acknowledgement describes the first TCP connection. The server event
// records the final path after checking the response.
func acknowledge(w http.ResponseWriter, flow *remoteFlow, result exits.Result, dns string) (net.Conn, *bufio.Reader, error) {
	client, b, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return nil, nil, err
	}
	info, _ := json.Marshal(result)
	header := "X-MP-Result: " + string(info)
	if flow != nil {
		flow.Exit, flow.Interface, flow.Remote, flow.Path, flow.DNS = result.Exit, result.Device, result.Remote, result.Path, dns
		flow.Attempts = result.Failures
		flow.Groups = flow.dependencies(result.Group)
		data, _ := json.Marshal(flow.Decision)
		header = "X-MP-Decision: " + base64.RawURLEncoding.EncodeToString(data)
	}
	b.WriteString("HTTP/1.1 200 Connection Established\r\n" + header + "\r\n\r\n")
	return client, b.Reader, b.Flush()
}

const maxOpening = 16384 + 5

func (f *remoteFlow) dependencies(selected string) []string {
	// Shared TCP can still fail over after CONNECT, during the first
	// response check. In this case the whole queue participates.
	if (f.grant.fallback || f.grant.inheritQueue) && len(f.grant.FallbackGroups) > 0 && !strings.HasPrefix(f.Network, "udp") {
		return f.Groups
	}
	if i := slices.Index(f.Groups, selected); i >= 0 {
		return f.Groups[:i+1]
	}
	return f.Groups
}

// Peek only. On unknown protocols the caller must relay all bytes unchanged.
// Never replay TLS early data, HTTP bodies, upgraded or pipelined requests.
func opening(r *bufio.Reader) []byte {
	first, err := r.Peek(1)
	if err != nil {
		return nil
	}
	switch first[0] {
	case 22:
		h, err := r.Peek(9)
		if err != nil || h[1] != 3 || h[2] > 3 || h[5] != 1 {
			return nil
		}
		size := int(binary.BigEndian.Uint16(h[3:5]))
		if size < 42 || size > 16384 || int(h[6])<<16+int(h[7])<<8+int(h[8]) != size-4 {
			return nil
		}
		data, err := r.Peek(5 + size)
		if err == nil {
			return data
		}
	case 'G', 'H':
		prefix, err := r.Peek(5)
		if err != nil || (!bytes.HasPrefix(prefix, []byte("GET ")) && !bytes.Equal(prefix, []byte("HEAD "))) {
			return nil
		}
		for {
			data, _ := r.Peek(r.Buffered())
			if end := bytes.Index(data, []byte("\r\n\r\n")); end >= 0 {
				block := data[:end+4]
				req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(block)))
				if err != nil || req.ProtoMajor != 1 || req.Body != http.NoBody || req.Header.Get("Upgrade") != "" || req.Header.Get("Expect") != "" {
					return nil
				}
				return block
			}
			if _, err := r.Peek(r.Buffered() + 1); err != nil {
				return nil
			}
		}
	}
	return nil
}

// Hold the response until it can be delivered intact to the tunnel.
// Once bytes have reached the client the relay never switches sockets.
func awaitOpening(ctx context.Context, upstream net.Conn, writer io.Writer, data []byte, timeout time.Duration) (*bufio.Reader, error) {
	deadline := time.Now().Add(timeout)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err := upstream.SetDeadline(deadline); err != nil {
		return nil, err
	}
	defer upstream.SetDeadline(time.Time{})
	if _, err := writer.Write(data); err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(upstream, maxOpening)
	if data[0] == 22 {
		h, err := r.Peek(5)
		if err != nil {
			return nil, fmt.Errorf("нет ответа TLS: %w", err)
		}
		n := int(binary.BigEndian.Uint16(h[3:5]))
		if h[0] != 22 || h[1] != 3 || n < 4 || n > 16384 {
			return nil, errors.New("нет подтверждения TLS от сервера")
		}
		block, err := r.Peek(n + 5)
		if err != nil {
			return nil, fmt.Errorf("неполный ответ TLS: %w", err)
		}
		if block[5] != 2 {
			return nil, errors.New("ожидался TLS ServerHello")
		}
	} else {
		for {
			b, _ := r.Peek(r.Buffered())
			if i := bytes.Index(b, []byte("\r\n")); i >= 0 {
				if !bytes.HasPrefix(b, []byte("HTTP/1.")) || i < 12 {
					return nil, errors.New("неверный ответ HTTP")
				}
				break
			}
			if _, err := r.Peek(r.Buffered() + 1); err != nil {
				return nil, fmt.Errorf("нет ответа HTTP: %w", err)
			}
		}
	}
	return r, nil
}
