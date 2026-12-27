package inbound

import (
	"context"
	"slices"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

type tcpInbound struct{}

func (tcpInbound) Network() []net.Network { return []net.Network{net.Network_TCP} }
func (tcpInbound) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}

// The ports of an inbound go to one listener where the transport takes them,
// each once, and otherwise to a listener each.
func TestPortsOfAnInboundShareAListener(t *testing.T) {
	if !internet.CanListenPorts {
		t.Skip("one listener for several ports needs Linux")
	}
	for _, joins := range []bool{true, false} {
		type call struct {
			port  net.Port
			ports []net.Port
		}
		var calls []call
		const name = "port-range-test"
		internet.Transports[name] = internet.Transport{
			Listen: func(ctx context.Context, _ net.Address, port net.Port, _ *internet.MemoryStreamConfig, _ internet.ConnHandler) (internet.Listener, error) {
				calls = append(calls, call{port, internet.ListenPortsFromContext(ctx)})
				return nil, context.Canceled // it need not start
			},
			NewConfig:      func() proto.Message { return new(stats.Config) }, // of no use
			ListensOnPorts: joins,
		}
		t.Cleanup(func() { delete(internet.Transports, name) })
		h, err := NewAlwaysOnInboundHandler(context.Background(), "in", &proxyman.ReceiverConfig{
			Listen:         net.NewIPOrDomain(net.LocalHostIP),
			PortList:       &net.PortList{Range: []*net.PortRange{{From: 443, To: 443}, {From: 20000, To: 20002}, {From: 20001, To: 20003}}},
			StreamSettings: &internet.StreamConfig{ProtocolName: name},
		}, nil, &policy.Instance{}, &stats.Instance{}, nil, func(context.Context, *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
			return tcpInbound{}, nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, worker := range h.workers {
			_ = worker.Start()
		}
		if !joins {
			if len(calls) != 7 || calls[1].port != 20000 || calls[1].ports != nil {
				t.Errorf("a listener each: %v", calls)
			}
			continue
		}
		if want := []net.Port{443, 20000, 20001, 20002, 20003}; len(calls) != 1 || calls[0].port != 443 || !slices.Equal(calls[0].ports, want) {
			t.Errorf("one listener: %v, want one on 443 for %v", calls, want)
		}
	}
}
