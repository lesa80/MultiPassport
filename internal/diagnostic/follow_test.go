package diagnostic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func answer(status int, location string) *http.Response {
	r := &http.Response{StatusCode: status, Header: make(http.Header), Body: http.NoBody}
	r.Header.Set("Location", location)
	return r
}

func TestLoginChain(t *testing.T) {
	for _, final := range []int{200, 403, 503} {
		count := 0
		steps, status, err := Follow(context.Background(), "https://mail.example:443/", func(req *http.Request, target string, step *Step) (*http.Response, error) {
			count++
			if req.Header.Get("Accept") == "" || !strings.HasPrefix(req.UserAgent(), "MultiPassport") {
				t.Fatal("missing diagnostic headers")
			}
			if req.Method != "GET" || req.Header.Get("Cookie") != "" || req.Header.Get("Referer") != "" {
				t.Fatal("unexpected request")
			}
			switch count {
			case 1:
				if req.Host != "mail.example" || target != "mail.example:443" {
					t.Fatal(req.Host, target)
				}
				return answer(302, "/owa/"), nil
			case 2:
				if req.URL.Path != "/owa/" {
					t.Fatal(req.URL)
				}
				return answer(302, "login?token=secret#private"), nil
			case 3:
				if req.URL.Path != "/owa/login" || req.URL.RawQuery != "token=secret" || req.URL.Fragment != "" {
					t.Fatal(req.URL)
				}
				return answer(307, "//auth.example:8443/end"), nil
			default:
				if target != "auth.example:8443" || req.Host != target {
					t.Fatal(target)
				}
				return answer(final, ""), nil
			}
		})
		if err != nil || status != final || len(steps) != 4 || steps[3].Status != final || steps[2].URL != "https://mail.example/owa/login" {
			t.Fatal(steps, status, err)
		}
		b, _ := json.Marshal(steps)
		if strings.Contains(string(b), "secret") || strings.Contains(string(b), "private") {
			t.Fatal("sensitive URL data persisted")
		}
	}
}

func TestRedirectStops(t *testing.T) {
	for _, location := range []string{"https://mail.example:443/#fragment", "", "http://other.example/", "https://user:secret@other.example/", "https://%zz/", "file:///etc/hosts"} {
		calls := 0
		steps, status, err := Follow(context.Background(), "https://mail.example/", func(*http.Request, string, *Step) (*http.Response, error) {
			calls++
			return answer(301, location), nil
		})
		if err == nil || status != 0 || calls != 1 || len(steps) != 1 || steps[0].Status != 301 || strings.Contains(err.Error(), "secret") {
			t.Fatal(location, steps, status, err)
		}
	}
}

func TestRedirectLimitAndFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		calls := 0
		steps, status, err := Follow(context.Background(), "https://mail.example/", func(*http.Request, string, *Step) (*http.Response, error) {
			calls++
			if fail && calls == 2 {
				return nil, errors.New("TLS failure")
			}
			return answer(308, fmt.Sprintf("/%d", calls)), nil
		})
		if err == nil || status != 0 || fail && (len(steps) != 2 || steps[1].Status != 0) || !fail && len(steps) != maxRedirects+1 {
			t.Fatal(steps, status, err)
		}
	}
}
