package device

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const PairName = "pair." + ServerName
const Version = "2.3.0"

// The invitation binds the selected endpoints and server certificate to a
// random single-use secret. Never put it in command lines, URLs or logs.
// The first field remains a single private IPv4:port for legacy local codes.
// For a pair of addresses the local endpoint must come first.
func invitationTargets(raw string) ([]string, error) {
	targets := strings.Split(raw, "\n")
	invalid := errors.New("неверные адреса приглашения")
	if len(targets) > 2 {
		return nil, invalid
	}
	for i, target := range targets {
		ap, err := netip.ParseAddrPort(target)
		if err != nil || !ap.Addr().Is4() || ap.Port() < 1024 || ap.String() != target {
			return nil, invalid
		}
		if ap.Addr().IsPrivate() {
			if i != 0 {
				return nil, invalid
			}
		} else if !ExternalIPv4(ap.Addr()) || i != len(targets)-1 {
			return nil, invalid
		}
	}
	return targets, nil
}

func parseInvitation(code string) ([]string, []byte, string, error) {
	invalid := errors.New("некорректный код подключения")
	parts := strings.Split(strings.TrimSpace(code), ".")
	if len(code) > 512 || len(parts) != 4 || parts[0] != "MP2" {
		return nil, nil, "", invalid
	}
	enc := base64.RawURLEncoding.Strict()
	for _, field := range parts[1:] {
		if strings.ContainsAny(field, "\r\n") {
			return nil, nil, "", invalid
		}
	}
	ep, err := enc.DecodeString(parts[1])
	targets, e := invitationTargets(string(ep))
	if err != nil || e != nil {
		return nil, nil, "", invalid
	}
	pin, err := enc.DecodeString(parts[2])
	secret, e := enc.DecodeString(parts[3])
	if err != nil || len(pin) != 32 || e != nil || len(secret) != 24 {
		return nil, nil, "", invalid
	}
	return targets, pin, parts[3], nil
}

// InvitationAddresses exposes only addresses for a local preview before consent.
func InvitationAddresses(code string) (string, error) {
	endpoints, _, _, err := parseInvitation(code)
	return strings.Join(endpoints, "\n"), err
}

func Invitation(endpoint string, der []byte) (string, [32]byte, error) {
	if _, err := invitationTargets(endpoint); err != nil {
		return "", [32]byte{}, err
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return "", [32]byte{}, err
	}
	pin := sha256.Sum256(der)
	enc := base64.RawURLEncoding
	token := enc.EncodeToString(secret)
	return "MP2." + enc.EncodeToString([]byte(endpoint)) + "." + enc.EncodeToString(pin[:]) + "." + token, sha256.Sum256([]byte(token)), nil
}

func Pair(ctx context.Context, dir, code string, replace bool) error {
	return PairAt(ctx, dir, code, replace, "")
}
func PairAt(ctx context.Context, dir, code string, replace bool, server string) error {
	return pair(ctx, dir, code, replace, server, nil)
}

// KeyStore encrypts a mobile credential before it reaches the filesystem.
type KeyStore interface {
	Seal([]byte) ([]byte, error)
	Unseal([]byte) ([]byte, error)
}

func PairSealed(ctx context.Context, dir, code string, vault KeyStore) error {
	if vault == nil {
		return errors.New("нет хранилища ключей")
	}
	return pair(ctx, dir, code, false, "", vault)
}

func mobileIdentity(dir string, vault KeyStore) (tls.Certificate, error) {
	b, e := os.ReadFile(filepath.Join(dir, "identity.sealed"))
	if e != nil {
		return tls.Certificate{}, e
	}
	data, e := vault.Unseal(b)
	if e != nil {
		return tls.Certificate{}, e
	}
	defer clear(data)
	return tls.X509KeyPair(data, data)
}

func pair(ctx context.Context, dir, code string, replace bool, server string, vault KeyStore) error {
	endpoints, pin, token, err := parseInvitation(code)
	if err != nil {
		return err
	}
	primary := endpoints[0]
	invalid := errors.New("некорректный код подключения")
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	if s, err := os.Lstat(dir); err == nil {
		if !s.IsDir() || !replace {
			return errors.New("подтвердите замену текущей привязки")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".mp-pair-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	var id tls.Certificate
	if vault != nil {
		raw, e := generatePEM(false)
		if e != nil {
			return e
		}
		sealed, e := vault.Seal(raw)
		clear(raw)
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(tmp, "identity.sealed"), sealed, 0600); e != nil {
			return e
		}
		id, err = mobileIdentity(tmp, vault)
	} else {
		key := filepath.Join(tmp, "identity.pem")
		if err = Generate(key, false); err != nil {
			return err
		}
		id, err = identity(key)
	}
	if err != nil {
		return err
	}
	// PairName selects the enrollment handler. The invitation pins the
	// self-signed server explicitly and its real SAN is ServerName.
	var peer []byte
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: PairName, Certificates: []tls.Certificate{id},
		InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) != 1 {
				return invalid
			}
			leaf := s.PeerCertificates[0]
			digest := sha256.Sum256(leaf.Raw)
			if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
				return errors.New("сертификат сервера не соответствует приглашению")
			}
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			if _, e := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: ServerName}); e != nil {
				return e
			}
			peer = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
			return nil
		}}
	dial := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 6 * time.Second}}
	if len(endpoints) > 1 && server == "" {
		if err = saveServers(filepath.Join(tmp, "servers"), strings.Join(endpoints, "\n")+"\n"); err != nil {
			return err
		}
	}
	if server != "" {
		_, port, _ := net.SplitHostPort(primary)
		names, e := addresses(server, port)
		if e != nil || len(names) != 1 {
			return invalid
		}
		endpoints, err = resolveHost(ctx, names[0], net.DefaultResolver.LookupNetIP, ExternalEndpoint(endpoints[len(endpoints)-1]))
		if err != nil {
			return err
		}
		if err = saveServers(filepath.Join(tmp, "servers"), names[0]+"\n"); err != nil {
			return err
		}
	}
	var conn net.Conn
	for _, endpoint := range endpoints {
		conn, err = dial.DialContext(ctx, "tcp4", endpoint)
		if err == nil {
			break
		}
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err = os.WriteFile(filepath.Join(tmp, "server.crt"), peer, 0600); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(tmp, "endpoint"), []byte(primary), 0600); err != nil {
		return err
	}
	if _, err = peerTLS(id, filepath.Join(tmp, "server.crt"), false); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+PairName+"/v1/pair", strings.NewReader(token))
	if err != nil {
		return err
	}
	req.Close = true
	if err = req.Write(conn); err != nil {
		return err
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		io.Copy(io.Discard, io.LimitReader(res.Body, 512))
		return errors.New("привязка отклонена. Проверьте срок кода и разрешённый IP")
	}
	if err = rememberServer(tmp, res.Header.Get(ServerInfoHeader)); err != nil {
		return err
	}
	backup := tmp + ".previous"
	moved := false
	if replace {
		if err = os.Rename(dir, backup); err == nil {
			moved = true
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err = os.Rename(tmp, dir); err != nil {
		if moved {
			if e := os.Rename(backup, dir); e != nil {
				return fmt.Errorf("прежняя привязка в %s: %w", backup, e)
			}
		}
		return err
	}
	return nil
}
