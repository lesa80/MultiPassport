package diagnostic

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxRedirects = 10

// Step contains only displayable fields. Never persist Location, query values,
// cookies or fragments from a login redirect in a diagnostic report.
type Step struct {
	URL    string `json:"url"`
	Status int    `json:"status,omitempty"`
	Exit   string `json:"exit,omitempty"`
	Device string `json:"device,omitempty"`
	Remote string `json:"remote,omitempty"`
	DNS    string `json:"dns,omitempty"`
}

type Fetch func(req *http.Request, target string, step *Step) (*http.Response, error)

// Exchange uses exactly the connection selected by the caller. No implicit
// redirects, proxy environment, cookie jar or system DNS.
func Exchange(req *http.Request, conn net.Conn) (*http.Response, error) {
	tr := &http.Transport{
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    10 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		DialContext:            func(context.Context, string, string) (net.Conn, error) { return conn, nil },
	}
	return tr.RoundTrip(req)
}

// Follow returns a nonzero final status only for a completed chain. The
// callback selects a route for every request, including relative redirects.
func Follow(ctx context.Context, raw string, fetch Fetch) ([]Step, int, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, 0, errors.New("некорректный адрес HTTPS")
	}
	var steps []Step
	seen := map[string]bool{}
	for {
		if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(u.String()) > 8192 {
			return steps, 0, errors.New("переход остановлен · требуется HTTPS без данных входа")
		}
		u.Fragment, u.RawFragment = "", ""
		u.Host = strings.ToLower(u.Host)
		if u.Port() == "443" {
			u.Host = strings.TrimSuffix(u.Host, ":443")
		}
		if u.Path == "" {
			u.Path = "/"
		}
		key := u.String()
		if seen[key] {
			return steps, 0, errors.New("обнаружен цикл перенаправлений")
		}
		if len(steps) > maxRedirects {
			return steps, 0, errors.New("более 10 перенаправлений")
		}
		seen[key] = true
		if err := ctx.Err(); err != nil {
			return steps, 0, err
		}
		req, err := NewRequest(ctx, http.MethodGet, key)
		if err != nil {
			return steps, 0, errors.New("некорректный адрес перехода")
		}
		req.Header.Set("Accept", "text/html, application/xhtml+xml, */*;q=0.8")
		req.Header.Set("User-Agent", "MultiPassport/2.3 (HTTPS diagnostic)")
		port := u.Port()
		if port == "" {
			port = "443"
		}
		display := *u
		display.RawQuery, display.ForceQuery = "", false
		step := Step{URL: display.String()}
		resp, err := fetch(req, net.JoinHostPort(u.Hostname(), port), &step)
		if err != nil {
			return append(steps, step), 0, err
		}
		resp.Body.Close()
		step.Status = resp.StatusCode
		steps = append(steps, step)
		switch resp.StatusCode {
		case 301, 302, 303, 307, 308:
			location := resp.Header.Get("Location")
			if location == "" {
				return steps, 0, errors.New("нет адреса для перенаправления")
			}
			u, err = u.Parse(location)
			if err != nil {
				return steps, 0, errors.New("некорректный адрес перенаправления")
			}
		default:
			return steps, step.Status, nil
		}
	}
}
