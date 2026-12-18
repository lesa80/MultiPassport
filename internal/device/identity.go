// Package device contains the portable, mutually authenticated TCP protocol.
package device

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const ServerName = "multipassport.internal"

// Generate creates a single identity file atomically, without replacing a key.
// Only Public returns data for transfer to the other machine.
func Generate(path string, server bool) error {
	data, err := generatePEM(server)
	if err != nil {
		return err
	}
	defer clear(data)
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".identity-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}

func identity(path string) (tls.Certificate, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return tls.Certificate{}, errors.New("для ключа нужен обычный файл с правами 0600")
	}
	return tls.LoadX509KeyPair(path, path)
}

func Public(path string) ([]byte, error) {
	c, err := identity(path)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), nil
}

func ReadPeer(peerPath string) (*x509.Certificate, error) {
	b, err := os.ReadFile(peerPath)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("ожидается один сертификат устройства")
	}
	return x509.ParseCertificate(block.Bytes)
}
func TLS(path, peerPath string, server bool) (*tls.Config, error) {
	c, err := identity(path)
	if err != nil {
		return nil, err
	}
	return peerTLS(c, peerPath, server)
}
func peerTLS(c tls.Certificate, peerPath string, server bool) (*tls.Config, error) {
	peer, err := ReadPeer(peerPath)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(peer)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{c}, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) != 1 || !s.PeerCertificates[0].Equal(peer) {
				return errors.New("неизвестное устройство")
			}
			return nil
		}}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
	} else {
		cfg.RootCAs = roots
		cfg.ServerName = ServerName
	}
	return cfg, nil
}

func ServerTLS(path string) (*tls.Config, error) {
	c, err := identity(path)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{c}, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: x509.NewCertPool()}, nil
}

func generatePEM(server bool) ([]byte, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "MultiPassport device"}, NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if server {
		c.DNSNames = []string{ServerName}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		return nil, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}

	defer clear(key)
	defer clear(k)
	var b bytes.Buffer
	if err = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		return nil, err
	}
	if err = pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: k}); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
