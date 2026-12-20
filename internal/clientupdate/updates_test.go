package clientupdate

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReleaseSelection(t *testing.T) {
	const releases = `[
        {"tag_name":"windows-v2.3.0-2","prerelease":true,"assets":[{"name":"MultiPassport.exe","state":"uploaded","size":200}]},
        {"tag_name":"windows-v2.3.0-8","assets":[{"name":"MultiPassport.exe","state":"starter","size":0}]},
        {"tag_name":"windows-v2.3.0-9","draft":true,"assets":[{"name":"MultiPassport.exe","state":"uploaded","size":200}]},
        {"tag_name":"macos-v2.3.0-36","prerelease":true,"assets":[{"name":"MultiPassport-2.3.0-36-macOS-arm64-preview.pkg","state":"uploaded","size":200}]},
        {"tag_name":"server-only","assets":[{"name":"server.tar.gz","state":"uploaded","size":128}]},
        {"tag_name":"draft","draft":true,"assets":[{"name":"MultiPassport-2.4.0-92-Android-arm64.apk","state":"uploaded","size":12}]},
        {"tag_name":"../bad","assets":[{"name":"MultiPassport-2.4.0-64-Android-arm64.apk","state":"uploaded","size":12}]},
        {"tag_name":"test","prerelease":true,"assets":[{"name":"MultiPassport-2.3.0-pilot.11-Android-arm64.apk","state":"uploaded","size":120}]},
        {"tag_name":"client-2.3.0","assets":[
            {"name":"MultiPassport-2.3.0-39-macOS-arm64-local.pkg","state":"uploaded","size":200},
            {"name":"MultiPassport-2.3.0-35-macOS-arm64-signed.pkg","state":"starter","size":0},
            {"name":"MultiPassport-2.3.0-34-macOS-arm64-signed.pkg","state":"uploaded","size":120},
            {"name":"MultiPassport-2.3.0-10-Android-arm64.apk","state":"uploaded","size":120}
        ]}
    ]`
	for _, tc := range []struct {
		channel      string
		installed    int
		message, tag string
	}{
		{"windows-preview", 1, "сборка 2", "windows-v2.3.0-2"},
		{"windows-preview", 2, "последняя", ""},
		{"macos-preview", 34, "сборка 36", "macos-v2.3.0-36"},
		{"macos-preview", 36, "последняя", ""},
		{"macos", 33, "сборка 34", "client-2.3.0"},
		{"android", 9, "сборка 10", "client-2.3.0"},
		{"android-pilot", 10, "сборка 11", "test"},
		{"macos", 34, "последняя", ""},
		{"android", 11, "новее", ""},
	} {
		calls := 0
		c := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			calls++
			want := fmt.Sprintf("https://api.github.com/repos/org/project/releases?per_page=50&page=%d", calls)
			if r.URL.String() != want || r.Header.Get("Authorization") != "" {
				t.Fatal("unexpected request")
			}
			body := releases
			if calls == 1 {
				body = "[" + strings.Repeat("{},", 49) + "{}]"
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		result, err := check(context.Background(), c, "org/project", tc.channel, tc.installed)
		url := ""
		if tc.tag != "" {
			url = "https://github.com/org/project/releases/tag/" + tc.tag
		}
		if err != nil || calls != 2 || result.URL != url || !strings.Contains(result.Message, tc.message) {
			t.Errorf("%+v got %+v, %v", tc, result, err)
		}
	}
}

func TestNoRelease(t *testing.T) {
	for _, tc := range []struct {
		repo       string
		status     int
		body, hint string
		bad        bool
	}{
		{"", 0, "", "GitHub Releases", false},
		{"invalid/repo/name", 0, "", "", true},
		{"org/project", 200, "[]", "нет подходящих", false},
		{"org/project", 200, "null", "", true},
		{"org/project", 429, "", "ограничил", false},
		{"org/project", 404, "", "", true},
		{"org/project", 200, `[{"tag_name":"v2","assets":[{"name":"MultiPassport-2.3.0-11-Android-arm64.apk","state":"uploaded","size":10}]}]`, "Подпись", false},
	} {
		c := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			if tc.status == 0 {
				t.Fatal("unexpected request")
			}
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		result, err := check(context.Background(), c, tc.repo, "android-pilot", 10)
		if (err != nil) != tc.bad || !strings.Contains(result.Message, tc.hint) {
			t.Errorf("%+v got %+v, %v", tc, result, err)
		}
	}
}

func TestAndroidReleaseAfter14(t *testing.T) {
	var best candidate
	for _, preview := range []bool{true, false} {
		var r release
		r.Tag = "android-v2.3.0-16"
		r.Prerelease = preview
		r.Assets = append(r.Assets, struct {
			Name  string `json:"name"`
			State string `json:"state"`
			Size  int64  `json:"size"`
		}{"MultiPassport-2.3.0-16-Android-arm64.apk", "uploaded", 123})
		best.consider(r, "android")
		if preview && best.build != 0 || !preview && best.build != 16 {
			t.Fatal("wrong Android channel")
		}
	}
}
