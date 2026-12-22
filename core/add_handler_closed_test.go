package core_test

import (
	"context"
	"errors"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
)

// The API may still take a request while the instance closes, and a library
// user may call after Close. Neither handler would ever serve: adding it must
// fail and leave nothing registered.
func TestAddHandlerRefusedByAClosedInstance(t *testing.T) {
	instance, err := core.New(&core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&stats.Config{}),
		serial.ToTypedMessage(&policy.Config{System: &policy.SystemPolicy{Stats: &policy.SystemPolicy_Stats{
			InboundUplink: true, InboundDownlink: true, OutboundUplink: true, OutboundDownlink: true,
		}}}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}

	err = core.AddInboundHandler(instance, &core.InboundHandlerConfig{
		Tag: "in",
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
			Listen:   net.NewIPOrDomain(net.LocalHostIP),
			PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(1)}},
		}),
		ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
			RewriteAddress: net.NewIPOrDomain(net.LocalHostIP), RewritePort: 80, AllowedNetworks: []net.Network{net.Network_TCP},
		}),
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("AddInboundHandler = %v, want the instance's context error", err)
	}
	err = core.AddOutboundHandler(instance, &core.OutboundHandlerConfig{
		Tag: "out", ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("AddOutboundHandler = %v, want the instance's context error", err)
	}

	if handlers := instance.Inbound.ListHandlers(context.Background()); len(handlers) != 0 {
		t.Errorf("the closed instance registered %d inbounds", len(handlers))
	}
	if handlers := instance.Outbound.ListHandlers(context.Background()); len(handlers) != 0 {
		t.Errorf("the closed instance registered %d outbounds", len(handlers))
	}
	instance.Stats.VisitCounters(func(name string, _ stats.Counter) bool {
		t.Errorf("the closed instance registered the counter %s", name)
		return true
	})
}

// A handler built just before the instance closes reaches its manager after
// the manager has closed the handlers it held.
func TestManagersRefuseAHandlerAfterTheInstanceClosed(t *testing.T) {
	instance, err := core.New(&core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{})}})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	in, err := inbound.NewHandler(instance.Ctx, &core.InboundHandlerConfig{
		Tag:              "in",
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(1)}}}),
		ProxySettings:    serial.ToTypedMessage(&dokodemo.Config{AllowedNetworks: []net.Network{net.Network_TCP}}),
	}, instance.Policy, instance.Stats, instance.Dispatcher, core.NewInboundProxy)
	if err != nil {
		t.Fatal(err)
	}
	out, err := outbound.NewHandler(instance.Ctx, &core.OutboundHandlerConfig{
		Tag: "out", ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
	}, instance.Policy, instance.Stats, core.NewOutboundProxy)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}

	if err := instance.Inbound.AddHandler(instance.Ctx, in); !errors.Is(err, context.Canceled) {
		t.Errorf("inbound AddHandler = %v, want the context error", err)
	}
	if err := instance.Outbound.AddHandler(instance.Ctx, out); !errors.Is(err, context.Canceled) {
		t.Errorf("outbound AddHandler = %v, want the context error", err)
	}
	if len(instance.Inbound.ListHandlers(context.Background())) != 0 || len(instance.Outbound.ListHandlers(context.Background())) != 0 {
		t.Error("a closed manager registered a handler")
	}
}
