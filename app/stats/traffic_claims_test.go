package stats

import (
	"testing"
)

func TestTrafficCounterClaimsEndWithConstruction(t *testing.T) {
	const name = "inbound>>>in>>>traffic>>>uplink"
	claim := func(m *Instance) func(bool) {
		t.Helper()
		uplink, downlink, settle := m.ClaimTrafficCounters("inbound", "in", true, false)
		if uplink == nil || uplink != m.GetCounter(name) || downlink != nil {
			t.Fatalf("claimed %v and %v, want the counter %s alone", uplink, downlink, name)
		}
		return settle
	}
	for _, c := range []struct {
		name  string
		build func(m *Instance)
		want  bool // the counter stays
	}{
		{"accepted", func(m *Instance) { claim(m)(true) }, true},
		{"rejected", func(m *Instance) { claim(m)(false) }, false},
		{"rejected with the tag of an earlier one", func(m *Instance) { claim(m)(true); claim(m)(false) }, true},
		{"rejected together, the first ends first", func(m *Instance) {
			first, second := claim(m), claim(m)
			first(false)
			if m.GetCounter(name) == nil {
				t.Error("the counter went while a handler that uses it was being built")
			}
			second(false)
		}, false},
		{"rejected together, the second ends first", func(m *Instance) {
			first, second := claim(m), claim(m)
			second(false)
			first(false)
		}, false},
		{"one accepted while the other is rejected", func(m *Instance) {
			first, second := claim(m), claim(m)
			second(true)
			first(false)
		}, true},
		{"one rejected while the other is accepted", func(m *Instance) {
			first, second := claim(m), claim(m)
			second(false)
			first(true)
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, err := NewManager(t.Context(), &Config{})
			if err != nil {
				t.Fatal(err)
			}
			c.build(m)
			if got := m.GetCounter(name) != nil; got != c.want {
				t.Errorf("counter registered = %t, want %t", got, c.want)
			}
			if len(m.claims) != 0 {
				t.Errorf("%d claims outlived the construction", len(m.claims))
			}
		})
	}
}

func TestClaimTrafficCountersWithoutStatistics(t *testing.T) {
	enabled, err := NewManager(t.Context(), &Config{})
	if err != nil {
		t.Fatal(err)
	}
	for name, claim := range map[string]func() (Counter, Counter, func(bool)){
		"no manager": func() (Counter, Counter, func(bool)) {
			return (*Instance)(nil).ClaimTrafficCounters("outbound", "out", true, true)
		},
		"disabled": func() (Counter, Counter, func(bool)) {
			return new(Instance).ClaimTrafficCounters("outbound", "out", true, true)
		},
		"no tag": func() (Counter, Counter, func(bool)) {
			return enabled.ClaimTrafficCounters("outbound", "", true, true)
		},
		"not wanted": func() (Counter, Counter, func(bool)) {
			return enabled.ClaimTrafficCounters("outbound", "out", false, false)
		},
	} {
		uplink, downlink, settle := claim()
		if uplink != nil || downlink != nil {
			t.Errorf("%s: got counters %v and %v", name, uplink, downlink)
		}
		settle(true)
	}
	if len(enabled.counters) != 0 {
		t.Errorf("registered %d counters nobody wanted", len(enabled.counters))
	}
}
