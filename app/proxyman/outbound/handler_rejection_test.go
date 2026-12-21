package outbound_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

// A handler built with the same tag while another is rejected keeps the
// counter they share (docs/FORK.md): the rejected one unregistered every
// counter it had registered, also one that the other had taken meanwhile.
func TestNewHandlerRejectedKeepsACounterAnotherHandlerTook(t *testing.T) {
	ctx := t.Context()
	pm, err := policy.New(ctx, &policy.Config{System: &policy.SystemPolicy{Stats: &policy.SystemPolicy_Stats{OutboundUplink: true, OutboundDownlink: true}}})
	if err != nil {
		t.Fatal(err)
	}
	sm, err := stats.NewManager(ctx, &stats.Config{})
	if err != nil {
		t.Fatal(err)
	}
	deps := proxy.Dependencies{Stats: sm, Policy: pm}
	config := &core.OutboundHandlerConfig{Tag: "same", ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}})}
	const name = "outbound>>>same>>>traffic>>>uplink"
	// The accepted handler is built while the rejected one is being built.
	var survivor *Handler
	_, err = NewHandler(ctx, config, deps, func(_ context.Context, _ *serial.TypedMessage, _ proxy.Dependencies) (proxy.Outbound, proto.Message, error) {
		b, e := NewHandler(ctx, config, deps, core.NewOutboundProxy)
		if e != nil {
			t.Fatal(e)
		}
		survivor = b.(*Handler)
		t.Cleanup(func() { survivor.Close() })
		c := sm.GetCounter(name)
		if c == nil {
			t.Fatal("counter absent before rollback")
		}
		c.Add(41)
		return nil, nil, context.Canceled
	})
	if err == nil || survivor == nil {
		t.Fatal("expected one accepted, one rejected")
	}
	if c := sm.GetCounter(name); c == nil || c.Value() != 41 {
		t.Fatalf("valid handler lost its shared counter: %v", c)
	}
}

// An XDRIVE VLESS sender that names no multiplex gets XDRIVE's pool, so
// SMUX next to it is refused from protobuf too (docs/FORK.md).
func TestNewHandlerRefusesSMuxNextToTheXDrivePool(t *testing.T) {
	cfg := &core.OutboundHandlerConfig{
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{SmuxSettings: &proxyman.SmuxConfig{Enabled: true, Protocol: "smux"}, StreamSettings: &internet.StreamConfig{ProtocolName: "xdrive"}}),
		ProxySettings:  serial.ToTypedMessage(&vlessoutbound.Config{Vnext: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP), Port: 443, User: &protocol.User{Account: serial.ToTypedMessage(&vless.Account{Id: "00112233-4455-6677-8899-aabbccddeeff"})}}}),
	}
	h, err := NewHandler(t.Context(), cfg, proxy.Dependencies{Policy: &policy.Instance{}}, core.NewOutboundProxy)
	if h != nil {
		defer h.Close()
		t.Fatal("accepted implicit XDRIVE pool with SMUX")
	}
	if err == nil || !strings.Contains(err.Error(), "settings.multiplex") {
		t.Fatalf("wrong error %v", err)
	}
}

// closeRecordingProxy reports whether its handler closed it.
type closeRecordingProxy struct {
	proxy.Outbound
	closed bool
}

func (p *closeRecordingProxy) Close() error { p.closed = true; return nil }

// A handler that NewHandler rejects after building its proxy closes that
// proxy, whatever the reason (docs/FORK.md): a failed SMUX client left it
// open, with a VLESS reverse's dial loop running.
func TestNewHandlerClosesTheProxyItRejects(t *testing.T) {
	cfg := &core.OutboundHandlerConfig{SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{SmuxSettings: &proxyman.SmuxConfig{Enabled: true, Protocol: "invalid"}})}
	p := new(closeRecordingProxy)
	_, err := NewHandler(t.Context(), cfg, proxy.Dependencies{Policy: &policy.Instance{}}, func(context.Context, *serial.TypedMessage, proxy.Dependencies) (proxy.Outbound, proto.Message, error) {
		return p, &vlessoutbound.Config{}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported mux protocol") {
		t.Fatalf("wrong error %v", err)
	}
	if !p.closed {
		t.Fatalf("created proxy not closed after %v", err)
	}
}
