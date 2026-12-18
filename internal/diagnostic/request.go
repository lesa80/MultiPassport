// Package diagnostic builds HTTP requests for end-site probes.
package diagnostic

import (
	"context"
	"net/http"
	"strings"
)

// NewRequest keeps the dial target intact. Some HTTPS virtual hosts reject
// the default port in the HTTP authority even when TLS succeeds.
func NewRequest(ctx context.Context, method, rawURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme == "https" {
		req.Host = strings.TrimSuffix(req.Host, ":443")
	}
	return req, nil
}
