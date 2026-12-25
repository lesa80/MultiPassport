package main

import (
	"errors"
	"multipassport.local/v2/internal/exits"
	"slices"
)

// A missing policy preserves server inheritance for every pre-existing enrollment.
// A present, empty policy explicitly denies all server paths.
type interfaceAccess struct {
	Queue     []string `json:"queue"`
	RulesOnly []string `json:"rulesOnly"`
}

func (a *interfaceAccess) validate(c exits.Config) error {
	if a == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, ids := range [][]string{a.Queue, a.RulesOnly} {
		for _, id := range ids {
			if c.Groups[id] == nil || seen[id] {
				return errors.New("проверьте связи устройства с интерфейсами")
			}
			seen[id] = true
		}
	}
	return nil
}

func (a *interfaceAccess) permits(id string) bool {
	return a == nil || slices.Contains(a.Queue, id) || slices.Contains(a.RulesOnly, id)
}

// An existing access map is still an authorization boundary. Removing an
// interface from an order alone never changes an explicit rule's permissions.
func (e enrollment) restrict(t *grant) {
	if t.LocalInterface != "" {
		return
	}
	a := e.access
	if a == nil && e.queue == nil && len(e.rulesOnly) == 0 {
		return
	}
	var order []string
	if t.inheritQueue || t.fallback {
		order = append([]string{t.Via}, t.FallbackGroups...)
		if e.queue != nil {
			order = slices.Clone(e.queue)
		} else {
			order = slices.DeleteFunc(order, func(id string) bool {
				return slices.Contains(e.rulesOnly, id) || a != nil && !slices.Contains(a.Queue, id)
			})
		}
	} else {
		before := 0
		for i, id := range append([]string{t.Via}, t.FallbackGroups...) {
			if a.permits(id) {
				if t.DirectStep != nil && i < t.DirectStep.Position-1 {
					before++
				}
				order = append(order, id)
			}
		}
		if t.DirectStep != nil {
			step := *t.DirectStep
			step.Position = before + 1
			t.DirectStep = &step
			t.DirectLast = before == len(order)
		}
	}
	t.Via, t.FallbackGroups = "", nil
	if len(order) > 0 {
		t.Via, t.FallbackGroups = order[0], order[1:]
	}
}
