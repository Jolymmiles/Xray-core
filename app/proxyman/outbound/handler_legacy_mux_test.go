package outbound_test

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
)

// A saved protobuf sender with the removed multiplex_settings (field 4) is
// refused when that setting is enabled and accepted when it is disabled, as
// the JSON loader does for the legacy "mux" block (docs/FORK.md). The field
// is reserved now, so such a sender used to build without any multiplexing,
// which changes the connection count and the wire framing silently.
func TestNewHandlerRefusesAnEnabledLegacyMultiplexSender(t *testing.T) {
	id := uuid.New()
	settings := serial.ToTypedMessage(&vlessoutbound.Config{Vnext: &protocol.ServerEndpoint{
		Address: net.NewIPOrDomain(net.LocalHostIP), Port: 443,
		User: &protocol.User{Account: serial.ToTypedMessage(&vless.Account{Id: id.String()})},
	}})
	newSender := func(value []byte) error {
		sender := serial.ToTypedMessage(&proxyman.SenderConfig{})
		sender.Value = value
		h, err := NewHandler(t.Context(), &core.OutboundHandlerConfig{SenderSettings: sender, ProxySettings: settings},
			proxy.Dependencies{Policy: &policy.Instance{}}, core.NewOutboundProxy)
		if h != nil {
			_ = h.Close()
		}
		return err
	}
	newHandler := func(field4 []byte) error {
		return newSender(append([]byte{0x22, byte(len(field4))}, field4...))
	}
	// enabled=true, concurrency=4, maxReuseTimes (field 30)=16, as f145e427
	// wrote it.
	if err := newHandler([]byte{8, 1, 16, 4, 0xf0, 1, 16}); err == nil || !strings.Contains(err.Error(), "settings.multiplex") {
		t.Fatalf("an enabled legacy multiplex sender: err = %v, want a refusal naming settings.multiplex", err)
	}
	// enabled=false, concurrency=4.
	if err := newHandler([]byte{8, 0, 16, 4}); err != nil {
		t.Fatalf("a disabled legacy multiplex sender: %v", err)
	}
	// No enabled field at all: proto3 omits false.
	if err := newHandler([]byte{16, 4}); err != nil {
		t.Fatalf("a legacy multiplex sender without enabled: %v", err)
	}
	// The field twice merges as one message: a later explicit false wins,
	// and a later occurrence without enabled keeps an earlier true.
	if err := newSender([]byte{0x22, 2, 8, 1, 0x22, 2, 8, 0}); err != nil {
		t.Fatalf("a legacy multiplex sender disabled by its last occurrence: %v", err)
	}
	if err := newSender([]byte{0x22, 2, 8, 1, 0x22, 2, 16, 4}); err == nil {
		t.Fatal("a legacy multiplex sender enabled by its first occurrence was accepted")
	}
}
