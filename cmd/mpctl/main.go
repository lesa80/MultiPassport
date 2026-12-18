package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"multipassport.local/v2/internal/control"
	"multipassport.local/v2/internal/exits"
)

func socket(ctx context.Context, _, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", control.Socket())
}

func tunnel(ctx context.Context, via, target string, result *exits.Result) (net.Conn, error) {
	conn, err := socket(ctx, "", "")
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	conn.SetDeadline(time.Now().Add(40 * time.Second))
	req := http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: make(http.Header)}
	req.Header.Set("X-MP-Via", via)
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, errors.New(strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal([]byte(resp.Header.Get("X-MP-Result")), result); err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}

func probe(via, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", errors.New("укажите HTTPS URL без учётных данных")
	}
	var result exits.Result
	client := http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 8 * time.Second,
			DialContext: func(ctx context.Context, _, target string) (net.Conn, error) {
				return tunnel(ctx, via, target, &result)
			}}}
	start := time.Now()
	resp, err := client.Get(raw)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	summary := fmt.Sprintf("%s → %s · %s · %s → %s · HTTP %d · %s", u.Host, result.Exit, result.Device, result.Local, result.Remote, resp.StatusCode, time.Since(start).Round(time.Millisecond))
	if len(result.Path) > 0 {
		summary += " · " + strings.Join(result.Path, " → ")
	}
	if len(result.Failures) > 0 {
		summary += " · предыдущие попытки: " + strings.Join(result.Failures, " → ")
	}
	if resp.StatusCode >= 400 {
		return summary, fmt.Errorf("сервер вернул %s", resp.Status)
	}
	return summary, nil
}

func inventory(active bool) error {
	client := http.Client{Timeout: 35 * time.Second, Transport: &http.Transport{DialContext: socket}}
	resp, err := client.Get("http://local/v1/exits")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return errors.New(string(body))
	}
	var states []exits.State
	if err := json.NewDecoder(resp.Body).Decode(&states); err != nil {
		return err
	}
	var wg sync.WaitGroup
	lines := make([]string, len(states))
	for i, state := range states {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value := strings.Join(state.Devices, " → ")
			if len(state.Path) > 0 {
				value = strings.Join(state.Path, " → ")
			}
			if state.Error != "" {
				value = state.Error
			} else if active {
				summary, err := probe(state.ID, state.Probe)
				value = summary
				if err != nil {
					value += " " + err.Error()
				}
			}
			lines[i] = fmt.Sprintf("%-10s %s", state.ID, strings.TrimSpace(value))
		}()
	}
	wg.Wait()
	fmt.Println(strings.Join(lines, "\n"))
	return nil
}

const usage = "mpctl exits list | mpctl exits status | mpctl probe --via ВЫХОД_ИЛИ_ГРУППА https://адрес | mpctl reconnect [--apply] ВЫХОД"

func run(args []string) error {
	if len(args) > 0 && args[0] == "reconnect" {
		return reconnect(args[1:])
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Println(usage)
		return nil
	}
	if len(args) == 2 && args[0] == "exits" && (args[1] == "list" || args[1] == "status") {
		return inventory(args[1] == "status")
	}
	if len(args) > 0 && args[0] == "probe" {
		flags := flag.NewFlagSet("probe", flag.ContinueOnError)
		via := flags.String("via", "", "выход или группа")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *via != "" && flags.NArg() == 1 {
			summary, err := probe(*via, flags.Arg(0))
			if summary != "" {
				fmt.Println(summary)
			}
			return err
		}
	}
	return errors.New(usage)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
