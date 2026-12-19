package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"multipassport.local/v2/internal/device"
)

type choice struct {
	Queue       []string          `json:"queue"`
	Disabled    []string          `json:"disabled"`
	QueueChange string            `json:"queueChange"`
	Changes     map[string]string `json:"changes"`
}

func readChoice(dir string) (map[string]choice, error) {
	all := map[string]choice{}
	raw, err := os.ReadFile(filepath.Join(dir, "group-switches.json"))
	if os.IsNotExist(err) {
		return all, nil
	}
	if err != nil || json.Unmarshal(raw, &all) != nil || all == nil {
		return nil, errors.New("не удалось прочитать порядок интерфейсов")
	}
	return all, nil
}

func allowed(s device.Session, id string) bool {
	if s.QueueGroups == nil {
		return slices.Contains(s.DefaultQueue, id)
	}
	return slices.Contains(s.QueueGroups, id)
}
func (c choice) order(s device.Session) []string {
	q := c.Queue
	if q == nil {
		q = s.DefaultQueue
	}
	out := []string{}
	for _, id := range q {
		if allowed(s, id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

func (c choice) sections(s device.Session) [3][]string {
	var a [3][]string
	q := c.order(s)
	for _, id := range q {
		if !slices.Contains(c.Disabled, id) {
			a[0] = append(a[0], id)
		}
	}
	for _, g := range s.Groups {
		if slices.Contains(c.Disabled, g.ID) {
			a[2] = append(a[2], g.ID)
		} else if !slices.Contains(q, g.ID) {
			a[1] = append(a[1], g.ID)
		}
	}
	return a
}

// Disabling keeps the original position so that enabling can restore it.
// Moving to rules only is distinct from an inherited (nil) queue.
func (c *choice) move(s device.Session, id string, section int, before string) error {
	if !s.QueueOnly || !allowed(s, id) || !slices.ContainsFunc(s.Groups, func(g device.Group) bool { return g.ID == id }) || section < 0 || section > 3 {
		return errors.New("перенос запрещён сервером")
	}
	stamp := strconv.FormatInt(time.Now().UnixNano(), 10)
	if section < 2 {
		q := slices.DeleteFunc(c.order(s), func(x string) bool { return x == id })
		if section == 0 {
			pos := slices.Index(q, before)
			if pos < 0 {
				pos = len(q)
			}
			q = slices.Insert(q, pos, id)
		}
		c.Queue = q
		c.QueueChange = stamp
	}
	if slices.Contains(c.Disabled, id) != (section == 2) {
		c.Disabled = slices.DeleteFunc(c.Disabled, func(x string) bool { return x == id })
		if section == 2 {
			c.Disabled = append(c.Disabled, id)
		}
		if c.Changes == nil {
			c.Changes = map[string]string{}
		}
		c.Changes[id] = stamp
	}
	return nil
}
func saveChoice(dir string, s device.Session, id string, section int, before string) error {
	all, err := readChoice(dir)
	if err != nil {
		return err
	}
	c := all[s.Revision]
	if !s.QueueOnly || s.Revision == "" || len(s.Groups) == 0 {
		return errors.New("очередью управляет сервер")
	}
	if id == "" {
		c.Queue = nil
		c.QueueChange = strconv.FormatInt(time.Now().UnixNano(), 10)
	} else if err = c.move(s, id, section, before); err != nil {
		return err
	}
	all[s.Revision] = c
	f, err := os.CreateTemp(dir, ".order-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(all)
	closed := f.Close()
	if err != nil {
		return err
	}
	if closed != nil {
		return closed
	}
	return os.Rename(f.Name(), filepath.Join(dir, "group-switches.json"))
}
