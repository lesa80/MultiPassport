package device

import (
	"errors"
	"slices"
	"sync"
	"time"
)

var errIPv6Only = errors.New("у домена есть только IPv6, туннель работает по IPv4")

// A DNS question does not identify the eventual app, port or protocol. Only
// learn from the authenticated fallback queue, never a private or pinned rule.
// Each new physical connection gets its own cache, unlike the virtual IP pool.
type FamilyCache struct {
	mu    sync.Mutex
	hosts map[string]familyEntry
}

type familyEntry struct {
	expires                         time.Time
	revision, rules, queue, skipped string
}

func (s Session) familyKey(selection groupSelection) familyEntry {
	return familyEntry{revision: s.Revision, rules: s.RulesRevision, queue: s.queueHeader(selection), skipped: s.skips(s.disabled(selection))}
}

func (c *FamilyCache) remember(host string, s Session, selection groupSelection, now time.Time) {
	off := s.disabled(selection)
	for _, t := range s.Targets {
		if t.MatchesHost(host) || t.AppOnly() && (t.LocalInterface != "" || t.DirectStep != nil || slices.Contains(off, t.Primary)) {
			return
		}
	}
	entry := s.familyKey(selection)
	entry.expires = now.Add(time.Minute)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hosts == nil {
		c.hosts = make(map[string]familyEntry)
	}
	if len(c.hosts) >= 256 {
		for k, v := range c.hosts {
			if !now.Before(v.expires) {
				delete(c.hosts, k)
			}
		}
		if len(c.hosts) >= 256 {
			return
		}
	}
	c.hosts[host] = entry
}

func (c *FamilyCache) forget(host string) {
	c.mu.Lock()
	delete(c.hosts, host)
	c.mu.Unlock()
}

func (c *FamilyCache) NoA(host string, s Session, dir string) bool {
	return c.noA(host, s, func() (groupSelection, error) { return s.selection(dir) })
}

func (c *FamilyCache) noA(host string, s Session, selection func() (groupSelection, error)) bool {
	if !s.DNSFamily || s.Settings != nil && s.Settings.IPv6 {
		return false
	}
	c.mu.Lock()
	entry, ok := c.hosts[host]
	if ok && !time.Now().Before(entry.expires) {
		delete(c.hosts, host)
		ok = false
	}
	c.mu.Unlock()
	if !ok {
		return false
	}
	// Avoid disk reads for ordinary lookups. A different queue must get
	// another attempt, even when Android still has the original mapping.
	current, err := selection()
	entry.expires = time.Time{}
	return err == nil && entry == s.familyKey(current)
}
