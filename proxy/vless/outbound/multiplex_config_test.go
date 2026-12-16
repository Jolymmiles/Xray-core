package outbound

import (
	"context"
	"strings"
	"testing"

	proxymanoutbound "github.com/xtls/xray-core/app/proxyman/outbound"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport/internet"
)

// A protobuf config or a HandlerService call skips the JSON checks, so the
// outbound refuses a reuse budget above the 65535 session IDs a connection
// has itself (docs/FORK.md).
func TestNewRefusesAReuseBudgetAboveTheSessionIDs(t *testing.T) {
	id := uuid.New()
	for _, multiplex := range []*vless.Multiplex{
		{MaxInnerConns: 4, MaxReuseTimes: 65536},
		{XudpMaxInnerConns: 4, XudpMaxReuseTimes: 65536},
		{MaxInnerConns: -1},
	} {
		_, err := New(context.Background(), &Config{
			Vnext: &protocol.ServerEndpoint{
				Address: net.NewIPOrDomain(net.LocalHostIP),
				Port:    443,
				User:    &protocol.User{Account: serial.ToTypedMessage(&vless.Account{Id: id.String()})},
			},
			Multiplex: multiplex,
		})
		if err == nil || !strings.Contains(err.Error(), "multiplex") || strings.Contains(err.Error(), "dialer") {
			t.Errorf("New(%v) = %v, want the multiplex settings refused", multiplex, err)
		}
	}
}

// An XDRIVE outbound multiplexes every connection, also when a protobuf
// config or a HandlerService call names no multiplex, which the JSON loader
// would have added; it needs the handler's dialer for that pool and refuses
// "xudpProxyUDP443": "skip", which would bypass it (docs/FORK.md).
func TestNewGivesXDriveAPoolWithoutAMultiplexConfig(t *testing.T) {
	v := newTestInstance(t, nil, nil, nil)
	id := uuid.New()
	ctx := session.ContextWithStreamSettings(v.handlerContext(), &internet.MemoryStreamConfig{ProtocolName: "xdrive"})
	config := func(multiplex *vless.Multiplex) *Config {
		return &Config{Vnext: &protocol.ServerEndpoint{
			Address: net.NewIPOrDomain(net.LocalHostIP),
			Port:    443,
			User:    &protocol.User{Account: serial.ToTypedMessage(&vless.Account{Id: id.String()})},
		}, Multiplex: multiplex}
	}
	if _, err := New(ctx, config(nil)); err == nil || !strings.Contains(err.Error(), "dialer") {
		t.Fatalf("New() without a dialer = %v, want the dialer required", err)
	}
	withDialer := session.ContextWithFullHandler(ctx, new(proxymanoutbound.Handler))
	h, err := New(withDialer, config(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	if h.multiplex == nil {
		t.Fatal("an XDRIVE outbound without a multiplex config opened no pool")
	}
	if _, err := New(withDialer, config(&vless.Multiplex{XudpProxyUDP443: "skip"})); err == nil {
		t.Fatal(`an XDRIVE outbound accepted "xudpProxyUDP443": "skip"`)
	}
}
