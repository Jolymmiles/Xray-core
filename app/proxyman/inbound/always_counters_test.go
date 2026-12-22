package inbound

import (
	"context"
	"errors"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy"
	"google.golang.org/protobuf/proto"
)

// An inbound that is refused, by its proxy's constructor or for its
// receiver, leaves no traffic counters behind, but does not take the
// counters of an accepted inbound with its tag along (docs/FORK.md).
func TestRejectedInboundLeavesNoCounters(t *testing.T) {
	names := []string{
		"inbound>>>in>>>traffic>>>uplink",
		"inbound>>>in>>>traffic>>>downlink",
	}
	rejected := func(context.Context, *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
		return nil, nil, errors.New("proxy settings refused")
	}
	built := func(context.Context, *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
		return newReadingInbound(), nil, nil
	}
	ports := func(port uint32) *proxyman.ReceiverConfig {
		return &proxyman.ReceiverConfig{PortList: &net.PortList{Range: []*net.PortRange{{From: port, To: port}}}}
	}
	for _, c := range []struct {
		name     string
		receiver *proxyman.ReceiverConfig
		create   CreateProxy
	}{
		{"proxy", ports(1), rejected},
		{"port 0", ports(0), built},
		{"unix path", new(proxyman.ReceiverConfig), func(context.Context, *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
			return unixInbound{newReadingInbound()}, nil, nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			pm, err := policy.New(t.Context(), &policy.Config{System: &policy.SystemPolicy{
				Stats: &policy.SystemPolicy_Stats{InboundUplink: true, InboundDownlink: true},
			}})
			if err != nil {
				t.Fatal(err)
			}
			sm, err := stats.NewManager(t.Context(), &stats.Config{})
			if err != nil {
				t.Fatal(err)
			}
			reject := func() {
				t.Helper()
				h, err := NewAlwaysOnInboundHandler(t.Context(), "in", c.receiver, nil, pm, sm, nil, func(ctx context.Context, settings *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
					// TUN and WireGuard take the counters of their inbound here.
					if h := FromContext(ctx); h.UplinkCounter == nil || h.DownlinkCounter == nil {
						t.Error("the proxy's constructor found no counters")
					}
					return c.create(ctx, settings)
				})
				if err == nil {
					_ = h.Close()
					t.Fatal("the inbound was accepted")
				}
			}
			reject()
			for _, name := range names {
				if sm.GetCounter(name) != nil {
					t.Errorf("the refused inbound left the counter %s", name)
				}
			}

			accepted, err := NewAlwaysOnInboundHandler(t.Context(), "in", ports(1), nil, pm, sm, nil, built)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = accepted.Close() })
			reject()
			if sm.GetCounter(names[0]) != accepted.UplinkCounter || sm.GetCounter(names[1]) != accepted.DownlinkCounter {
				t.Error("the refused inbound unregistered the counters of the accepted one")
			}
		})
	}
}

// unixInbound listens on a Unix socket, for which the receiver names no path.
type unixInbound struct{ proxy.Inbound }

func (unixInbound) Network() []net.Network { return []net.Network{net.Network_UNIX} }
