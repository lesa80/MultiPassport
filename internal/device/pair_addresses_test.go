package device

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestInvitationAddresses(t *testing.T) {
	const local = "192.168.0.5:18784"
	const remote = "203.0.113.50:9999"
	for _, raw := range []string{local, remote, local + "\n" + remote} {
		code, digest, err := Invitation(raw, []byte("server"))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := InvitationAddresses(code); err != nil || got != raw {
			t.Fatalf("preview %q: %v", got, err)
		}
		_, pin, secret, err := parseInvitation(code)
		if err != nil || len(pin) != 32 || sha256.Sum256([]byte(secret)) != digest {
			t.Fatal("incorrect token or pin")
		}
		for _, bad := range []string{code[:len(code)-1], code + ".", strings.Replace(code, "MP2.", "MP3.", 1)} {
			if _, err := InvitationAddresses(bad); err == nil {
				t.Fatal("bad invitation accepted")
			}
		}
	}
	for _, bad := range []string{"", local + "\n", local + "\n" + local, remote + "\n" + local, remote + "\n" + remote, local + "\n" + remote + "\n" + remote, "127.0.0.1:9999", "100.64.1.1:9999", "0.0.0.0:1234", "169.254.1.1:9999", "[::1]:9999", "198.18.0.2:9999", "dns.example:9999", "203.0.113.5:80"} {
		if _, _, err := Invitation(bad, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
