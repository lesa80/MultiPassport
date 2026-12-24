package main

import (
	"multipassport.local/v2/internal/device"
	"multipassport.local/v2/internal/diagnostic"
	"multipassport.local/v2/internal/exits"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type event struct {
	retried     int64               // replayed opening bytes on unsuccessful paths
	AppIdentity *device.AppIdentity `json:"appIdentity,omitempty"`
	Steps       []diagnostic.Step   `json:"steps,omitempty"`
	Network     string              `json:"network,omitempty"`
	ExternalIP  string              `json:"externalIP,omitempty"`
	exits.Result
	ID          int      `json:"id"`
	Start       int64    `json:"start"`
	End         int64    `json:"end,omitempty"`
	Target      string   `json:"target"`
	GroupOrder  []string `json:"groupOrder,omitempty"`
	Via         string   `json:"via"`
	Client      string   `json:"client"`
	Source      string   `json:"source,omitempty"`
	Application string   `json:"application,omitempty"`
	Condition   string   `json:"condition,omitempty"`
	Rule        string   `json:"rule,omitempty"`
	Status      int      `json:"status,omitempty"`
	Error       string   `json:"error,omitempty"`
	Down        int64    `json:"down"`
	Up          int64    `json:"up"`
	URL         string   `json:"url,omitempty"`
	DNS         string   `json:"dns,omitempty"`
	DialMS      int64    `json:"dialMs,omitempty"`
	TLSMS       int64    `json:"tlsMs,omitempty"`
}
type history struct {
	windows    map[string]*trafficWindow
	localFlows map[string]localEntry
	totals     map[string]deviceTotals
	sync.Mutex
	next           int
	active         map[int]*event
	recent         []event
	errors         int
	received, sent int64
}

func (h *history) begin(target, via, client, rule string) *event {
	h.Lock()
	defer h.Unlock()
	h.next++
	e := &event{ID: h.next, Start: time.Now().UnixMilli(), Target: target, Via: via, Client: client, Rule: rule}
	if h.active == nil {
		h.active = make(map[int]*event)
	}
	h.active[e.ID] = e
	return e
}
func (h *history) finish(e *event, err error) event {
	h.Lock()
	defer h.Unlock()
	return h.finishLocked(e, err)
}
func (h *history) finishLocked(e *event, err error) event {
	e.End = time.Now().UnixMilli()
	if err != nil {
		e.Error = err.Error()
	}
	if e.Error != "" || e.Status >= 400 || len(e.Steps) > 0 && e.Status >= 300 {
		h.errors++
	}
	if e.Source != "" && h.totals != nil {
		if t, ok := h.totals[e.Source]; ok {
			t.Total++
			t.Up += e.Up
			t.Down += e.Down
			if e.Error != "" || e.Status >= 400 {
				t.Errors++
			}
			h.totals[e.Source] = t
		}
	}
	if t := h.windows[e.Source]; t != nil {
		t.add(e, 1)
	}
	delete(h.active, e.ID)
	h.recent = append(h.recent, *e)
	if len(h.recent) > 300 {
		h.recent = h.recent[1:]
	}
	return *e
}
func (h *history) snapshot() map[string]any {
	h.Lock()
	defer h.Unlock()
	h.expireLocal(time.Now())
	rows := append([]event{}, h.recent...)
	for _, e := range h.active {
		rows = append(rows, *e)
	}
	slices.SortFunc(rows, func(a, b event) int { return b.ID - a.ID })
	return map[string]any{"events": rows, "active": len(h.active), "total": h.next, "errors": h.errors, "up": h.sent, "down": h.received}
}

type counter struct {
	net.Conn
	history *history
	event   *event
	down    bool
}

func (w counter) Write(b []byte) (int, error) {
	n, err := w.Conn.Write(b)
	w.history.record(w.event, w.down, n)
	return n, err
}
func (h *history) record(row *event, down bool, n int) {
	h.Lock()
	if down {
		row.Down += int64(n)
		h.received += int64(n)
	} else {
		row.Up += int64(n)
		h.sent += int64(n)
	}
	h.Unlock()
}

func localProcess(c net.Conn) string {
	unix, ok := c.(*net.UnixConn)
	if !ok {
		return "Локальный клиент"
	}
	raw, err := unix.SyscallConn()
	if err != nil {
		return "Локальный клиент"
	}
	var cred *syscall.Ucred
	raw.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	if cred == nil {
		return "Локальный клиент"
	}
	pid := strconv.Itoa(int(cred.Pid))
	if path, err := os.Readlink("/proc/" + pid + "/exe"); err == nil {
		return filepath.Base(path) + " · " + pid
	}
	return "PID " + pid
}
