package outbound_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
)

// A handler that NewHandler rejects leaves no traffic counters behind
// (docs/FORK.md): a HandlerService AddOutbound with an invalid multiplex
// budget, which the proxy's constructor refuses after the counters exist,
// left outbound>>>TAG>>>traffic counters with no handler. A counter that
// existed before the call stays. The fork's
// TestNewHandlerRejectedMuxBudgetRegistersNoCounters held this before the
// sync.
func TestNewHandlerRejectedRegistersNoCounters(t *testing.T) {
	ctx := context.Background()
	pm, err := policy.New(ctx, &policy.Config{System: &policy.SystemPolicy{
		Stats: &policy.SystemPolicy_Stats{OutboundUplink: true, OutboundDownlink: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	sm, err := stats.NewManager(ctx, &stats.Config{})
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	config := &core.OutboundHandlerConfig{
		Tag: "rejected",
		ProxySettings: serial.ToTypedMessage(&vlessoutbound.Config{
			Vnext: &protocol.ServerEndpoint{
				Address: net.NewIPOrDomain(net.LocalHostIP),
				Port:    443,
				User:    &protocol.User{Account: serial.ToTypedMessage(&vless.Account{Id: id.String()})},
			},
			Multiplex: &vless.Multiplex{MaxInnerConns: 4, MaxReuseTimes: 65536},
		}),
	}
	_, err = NewHandler(ctx, config, proxy.Dependencies{Policy: pm, Stats: sm}, core.NewOutboundProxy)
	if err == nil {
		t.Fatal("NewHandler accepted maxReuseTimes 65536")
	}
	for _, name := range []string{
		"outbound>>>rejected>>>traffic>>>uplink",
		"outbound>>>rejected>>>traffic>>>downlink",
	} {
		if sm.GetCounter(name) != nil {
			t.Errorf("rejected handler left counter %s", name)
		}
	}

	// The counter of a handler that holds the tag already is not removed.
	kept, err := sm.RegisterCounter("outbound>>>rejected>>>traffic>>>uplink")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHandler(ctx, config, proxy.Dependencies{Policy: pm, Stats: sm}, core.NewOutboundProxy); err == nil {
		t.Fatal("NewHandler accepted maxReuseTimes 65536")
	}
	if sm.GetCounter("outbound>>>rejected>>>traffic>>>uplink") != kept {
		t.Error("a rejected handler removed a counter it did not register")
	}
}
