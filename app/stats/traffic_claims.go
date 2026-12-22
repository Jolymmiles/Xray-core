package stats

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
)

// counterClaim counts the handlers being built that use a counter. When the
// last of them is done the claim goes, and the counter with it only if those
// handlers created it and none of them was accepted, also when several with
// one tag were built at once (docs/FORK.md).
type counterClaim struct {
	building int
	created  bool // the counter did not exist when the first claim began
	accepted bool
}

// ClaimTrafficCounters returns the uplink and downlink traffic counters of a
// handler that is being built, or nil for one that is not wanted, and
// registers those that are missing. direction is "inbound" or "outbound". The
// handler calls settle once, when it is accepted (true) or rejected (false).
func (m *Instance) ClaimTrafficCounters(direction, tag string, uplink, downlink bool) (uplinkCounter, downlinkCounter Counter, settle func(accepted bool)) {
	if m == nil || m.counters == nil || tag == "" {
		return nil, nil, func(bool) {}
	}
	m.access.Lock()
	defer m.access.Unlock()

	var claimed []string
	claim := func(name string) Counter {
		counter, found := m.counters[name]
		if !found {
			errors.LogDebug(context.Background(), "create new counter ", name)
			counter = new(counterImpl)
			m.counters[name] = counter
		}
		current := m.claims[name]
		if current == nil {
			current = &counterClaim{created: !found}
			m.claims[name] = current
		}
		current.building++
		claimed = append(claimed, name)
		return counter
	}
	if uplink {
		uplinkCounter = claim(direction + ">>>" + tag + ">>>traffic>>>uplink")
	}
	if downlink {
		downlinkCounter = claim(direction + ">>>" + tag + ">>>traffic>>>downlink")
	}

	return uplinkCounter, downlinkCounter, func(accepted bool) {
		m.access.Lock()
		defer m.access.Unlock()
		for _, name := range claimed {
			current := m.claims[name]
			current.building--
			current.accepted = current.accepted || accepted
			if current.building > 0 {
				continue
			}
			delete(m.claims, name)
			if current.created && !current.accepted {
				errors.LogDebug(context.Background(), "remove counter ", name)
				delete(m.counters, name)
			}
		}
	}
}
