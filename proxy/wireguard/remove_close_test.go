package wireguard

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	stdnet "net"
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	proxymanoutbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"google.golang.org/protobuf/proto"
)

// A WireGuard outbound creates its TUN and its device in the constructor and
// brings the device up on first use. Removing it through the outbound manager
// (HandlerService RemoveOutbound) must close the device and with it the TUN's
// stack, and closing the manager or the handler afterwards must not fail.
// netTun.Close runs once whoever calls it (TestNetTUNCloseIsIdempotent).
func TestRemovedOutboundClosesTUNOnce(t *testing.T) {
	// core registers the transports; this test builds the handler without it.
	transports := internet.Transports
	internet.Transports = map[string]internet.Transport{
		"tcp": {NewConfig: func() interface{} { return new(tcp.Config) }, Dial: tcp.Dial, Listen: tcp.ListenTCP},
	}
	t.Cleanup(func() { internet.Transports = transports })
	for _, test := range []struct {
		name     string
		deviceUp bool
	}{
		{name: "unused"},
		{name: "device up", deviceUp: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The peer endpoint is a socket the test owns, so nothing the
			// device sends goes to a closed port or off the host.
			peer, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = peer.Close() })

			ctx := context.Background()
			ohm, err := proxymanoutbound.New(ctx, &proxyman.OutboundConfig{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ohm.Close() })
			createWireGuard := func(ctx context.Context, message *serial.TypedMessage, deps proxy.Dependencies) (proxy.Outbound, proto.Message, error) {
				config := new(DeviceConfig)
				if err := proto.Unmarshal(message.Value, config); err != nil {
					return nil, nil, err
				}
				client, err := NewClient(proxy.ContextWithDependencies(ctx, deps), config)
				return client, config, err
			}
			outboundHandler, err := proxymanoutbound.NewHandler(ctx, &configpb.OutboundHandlerConfig{
				Tag:            "wg",
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: &internet.StreamConfig{}}),
				ProxySettings: serial.ToTypedMessage(&DeviceConfig{
					SecretKey: newTestWireGuardKey(t),
					Endpoint:  []string{"10.0.0.2"},
					Peers: []*PeerConfig{{
						PublicKey:  newTestWireGuardKey(t),
						Endpoint:   peer.LocalAddr().String(),
						AllowedIps: []string{"0.0.0.0/0"},
					}},
					Mtu:         1420,
					IsClient:    true,
					NoKernelTun: true,
				}),
			}, proxy.Dependencies{Policy: &policy.Instance{}}, createWireGuard)
			if err != nil {
				t.Fatal(err)
			}
			if err := ohm.AddHandler(ctx, outboundHandler); err != nil {
				t.Fatal(err)
			}
			if err := ohm.Start(); err != nil {
				t.Fatal(err)
			}

			handler := ohm.GetHandler("wg").(*proxymanoutbound.Handler).GetOutbound().(*Handler)
			t.Cleanup(func() { _ = handler.Close() })
			if test.deviceUp {
				if err := handler.up(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			remote := netip.MustParseAddrPort("10.0.0.3:53")
			conn, err := handler.tnet.DialUDPAddrPort(netip.AddrPort{}, remote)
			if err != nil {
				t.Fatalf("the TUN's stack refused a socket before the removal: %v", err)
			}
			_ = conn.Close()

			if err := ohm.RemoveHandler(context.Background(), "wg"); err != nil {
				t.Fatal(err)
			}
			handler.mu.Lock()
			device := handler.dev
			handler.mu.Unlock()
			if device != nil {
				t.Fatal("removing the outbound left its device open")
			}
			if conn, err := handler.tnet.DialUDPAddrPort(netip.AddrPort{}, remote); err == nil {
				_ = conn.Close()
				t.Fatal("removing the outbound left the TUN's stack open")
			}
			if err := ohm.Close(); err != nil {
				t.Fatal(err)
			}
			if err := handler.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func newTestWireGuardKey(t *testing.T) string {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(key.Bytes())
}
