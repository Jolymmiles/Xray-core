package core_test

import (
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

// The inbound manager closes an inbound it refuses for a duplicate tag
// (b813aa5f). A refused VLESS inbound whose user names an outbound's tag as
// its reverse must leave that outbound registered.
func TestAddInboundHandlerRefusingADuplicateKeepsTheOutbounds(t *testing.T) {
	server, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{{Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{})}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	direct := server.Outbound.GetHandler("direct")
	if direct == nil {
		t.Fatal("no direct outbound")
	}

	inboundConfig := func(users ...*protocol.User) *core.InboundHandlerConfig {
		return &core.InboundHandlerConfig{
			Tag: "in",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(tcp.PickPort())}},
			}),
			ProxySettings: serial.ToTypedMessage(&vlessinbound.Config{Decryption: "none", Users: users}),
		}
	}
	if err := core.AddInboundHandler(server, inboundConfig()); err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	duplicate := inboundConfig(&protocol.User{
		Email:   "user@example.com",
		Account: serial.ToTypedMessage(&vless.Account{Id: userID.String(), Reverse: &vless.Reverse{Tag: "direct"}}),
	})
	if err := core.AddInboundHandler(server, duplicate); err == nil {
		t.Fatal("added a second inbound with the tag in")
	}
	if server.Outbound.GetHandler("direct") != direct {
		t.Fatal("the refused inbound removed the outbound its user names as reverse")
	}
}
