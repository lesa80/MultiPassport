package diagnostic

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"testing"
)

func TestProbeHostOnWire(t *testing.T) {
	for _, tc := range []struct{ scheme, target, want string }{
		{"https", "mail.example.org:443", "mail.example.org"},
		{"https", "mail.example.org", "mail.example.org"},
		{"https", "mail.example.org:8443", "mail.example.org:8443"},
		{"https", "192.0.2.10:443", "192.0.2.10"},
		{"https", "[2001:db8::443]:443", "[2001:db8::443]"},
		{"https", "[2001:db8::443]", "[2001:db8::443]"},
		{"http", "mail.example.org:443", "mail.example.org:443"},
	} {
		t.Run(tc.scheme+"-"+tc.target, func(t *testing.T) {
			req, err := NewRequest(context.Background(), http.MethodGet, tc.scheme+"://"+tc.target+"/")
			if err != nil {
				t.Fatal(err)
			}
			if req.URL.Host != tc.target {
				t.Fatalf("dial target changed to %q", req.URL.Host)
			}
			var wire bytes.Buffer
			if err := req.Write(&wire); err != nil {
				t.Fatal(err)
			}
			got, err := http.ReadRequest(bufio.NewReader(&wire))
			if err != nil {
				t.Fatal(err)
			}
			if got.Host != tc.want {
				t.Fatalf("Host = %q, want %q", got.Host, tc.want)
			}
		})
	}
}
