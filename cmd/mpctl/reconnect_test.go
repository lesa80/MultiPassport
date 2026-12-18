package main

import (
	"errors"
	"slices"
	"testing"
)

func TestRestoreChain(t *testing.T) {
	order := []string{"outer", "inner"}
	for _, tc := range []struct {
		name  string
		inner bool
		fail  string
		want  []string
	}{
		{"site outage", true, "check outer", []string{"up outer", "up inner", "check outer", "check inner"}},
		{"missing transport", true, "up outer", []string{"up outer"}},
		{"previously disabled", false, "", []string{"up outer", "check outer"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			fault := errors.New("offline")
			record := func(step string) func(string) error {
				return func(id string) error {
					s := step + " " + id
					calls = append(calls, s)
					if s == tc.fail {
						return fault
					}
					return nil
				}
			}
			err := restoreChain(order, map[string]bool{"outer": true, "inner": tc.inner}, record("up"), record("check"))
			if !slices.Equal(calls, tc.want) || (tc.fail == "" && err != nil) || (tc.fail != "" && !errors.Is(err, fault)) {
				t.Fatalf("calls %v, err %v", calls, err)
			}
		})
	}
}
