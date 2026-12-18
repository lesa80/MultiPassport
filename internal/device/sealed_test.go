package device

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

type testVault struct{ cipher.AEAD }

func (v testVault) Seal(b []byte) ([]byte, error) {
	n := make([]byte, v.NonceSize())
	rand.Read(n)
	return v.AEAD.Seal(n, n, b, nil), nil
}
func (v testVault) Unseal(b []byte) ([]byte, error) {
	return v.AEAD.Open(nil, b[:v.NonceSize()], b[v.NonceSize():], nil)
}

func TestSealedCredential(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	vault := testVault{aead}
	data, err := generatePEM(false)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := vault.Seal(data)
	if err != nil || bytes.Contains(protected, []byte("PRIVATE KEY")) {
		t.Fatal("credential must be encrypted")
	}
	path := filepath.Join(dir, "identity.sealed")
	if err = os.WriteFile(path, protected, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = mobileIdentity(dir, vault); err != nil {
		t.Fatal(err)
	}
	protected[len(protected)-1] ^= 1
	if err = os.WriteFile(path, protected, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = mobileIdentity(dir, vault); err == nil {
		t.Fatal("modified ciphertext accepted")
	}
}
