package outbound

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	"google.golang.org/protobuf/proto"
)

func TestNewHandlerCreatesSingMuxClient(t *testing.T) {
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{}})

	handler, err := NewHandler(ctx, &configpb.OutboundHandlerConfig{
		Tag: "smux-out",
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
			SmuxSettings: &proxyman.SmuxConfig{
				Enabled:        true,
				Protocol:       "smux",
				MaxConnections: 2,
				OnlyTcp:        true,
			},
		}),
		ProxySettings: serial.ToTypedMessage(&freedom.Config{
			Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
		}),
	}, proxy.Dependencies{Policy: &policy.Instance{}}, createFreedom)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handler.Close() })

	concrete := handler.(*Handler)
	if concrete.smux == nil {
		t.Fatal("SMUX client was not created")
	}
	if concrete.smux.ShouldHandle(X.Network_UDP) {
		t.Fatal("UDP must bypass SMUX when onlyTcp is enabled")
	}
}

func TestNewHandlerMapsSingMuxBrutalRates(t *testing.T) {
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{}})

	_, err := NewHandler(ctx, &configpb.OutboundHandlerConfig{
		Tag: "smux-brutal-out",
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
			SmuxSettings: &proxyman.SmuxConfig{
				Enabled:  true,
				Protocol: "smux",
				Brutal: &proxyman.BrutalConfig{
					Enabled: true,
					UpBps:   65_535,
					DownBps: 65_536,
				},
			},
		}),
		ProxySettings: serial.ToTypedMessage(&freedom.Config{
			Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
		}),
	}, proxy.Dependencies{Policy: &policy.Instance{}}, createFreedom)
	if err == nil {
		t.Fatal("invalid Brutal rate reached NewClient without validation")
	}
}

// createFreedom builds the Freedom outbound of these tests, as core's proxy
// table does.
func createFreedom(ctx context.Context, message *serial.TypedMessage, deps proxy.Dependencies) (proxy.Outbound, proto.Message, error) {
	config := new(freedom.Config)
	if err := proto.Unmarshal(message.Value, config); err != nil {
		return nil, nil, err
	}
	h, err := freedom.New(proxy.ContextWithDependencies(ctx, deps), config)
	return h, config, err
}
