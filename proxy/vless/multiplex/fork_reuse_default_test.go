package multiplex

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/proxy/vless"
)

// A zero reuse budget is 1024 sessions per connection however the config
// arrives (docs/FORK.md). JSON applied the default, but a protobuf config or
// a HandlerService AddOutbound reached the pool with zero, which admits
// sessions until the 65535 IDs of a connection run out. XDRIVE keeps 65535.
func TestNewClientAppliesTheDefaultReuseBudget(t *testing.T) {
	config := &vless.Multiplex{MaxInnerConns: 4, XudpMaxInnerConns: 4}
	c := NewClient(context.Background(), config, "tcp", nil)
	for name, p := range map[string]*Pool{"main": c.tcp, "xudp": c.udp} {
		if p.strategy.MaxReuseTimes != 1024 {
			t.Errorf("%s pool budget %d, want 1024", name, p.strategy.MaxReuseTimes)
		}
	}
	set := NewClient(context.Background(), &vless.Multiplex{MaxInnerConns: 4, MaxReuseTimes: 16}, "tcp", nil)
	if set.tcp.strategy.MaxReuseTimes != 16 {
		t.Errorf("a set budget became %d, want 16", set.tcp.strategy.MaxReuseTimes)
	}
	xdrive := NewClient(context.Background(), &vless.Multiplex{}, "xdrive", nil)
	if xdrive.tcp.strategy.MaxReuseTimes != 65535 {
		t.Errorf("XDRIVE budget %d, want 65535", xdrive.tcp.strategy.MaxReuseTimes)
	}
}
