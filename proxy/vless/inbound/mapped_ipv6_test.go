package inbound_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	stdnet "net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/testing/servers/tcp"
	_ "github.com/xtls/xray-core/transport/internet/raw"
)

func startLoopbackEchoTarget(t *testing.T) (*stdnet.TCPAddr, *atomic.Int32) {
	t.Helper()
	listener, err := stdnet.ListenTCP("tcp", &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener.Addr().(*stdnet.TCPAddr), &accepted
}

func startMappedIPv6VLESSServer(t *testing.T, userID uuid.UUID, mode string) net.Port {
	t.Helper()
	port := tcp.PickPort()
	apps := []*serial.TypedMessage{
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.InboundConfig{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	}

	var freedomConfig *freedom.Config
	switch mode {
	case "open":
		freedomConfig = &freedom.Config{
			Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
		}
	case "guard":
		freedomConfig = &freedom.Config{}
	case "router":
		freedomConfig = &freedom.Config{
			Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
		}
		rules, err := geodata.ParseIPRules([]string{"127.0.0.0/8"})
		if err != nil {
			t.Fatal(err)
		}
		apps = append(apps, serial.ToTypedMessage(&router.Config{
			Rule: []*router.RoutingRule{
				{
					Ip:        rules,
					TargetTag: &router.RoutingRule_Tag{Tag: "block"},
				},
			},
		}))
	default:
		t.Fatalf("unknown mode %q", mode)
	}

	server, err := core.New(&core.Config{
		App: apps,
		Inbound: []*core.InboundHandlerConfig{
			{
				Tag: "vless-in",
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					Listen:   net.NewIPOrDomain(net.LocalHostIP),
					PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
				}),
				ProxySettings: serial.ToTypedMessage(&vlessinbound.Config{
					Decryption: "none",
					Users: []*protocol.User{
						{
							Email:   "mapped@example.com",
							Account: serial.ToTypedMessage(&vless.Account{Id: userID.String()}),
						},
					},
				}),
			},
		},
		Outbound: []*core.OutboundHandlerConfig{
			{
				Tag:           "direct",
				ProxySettings: serial.ToTypedMessage(freedomConfig),
			},
			{
				Tag: "block",
				ProxySettings: serial.ToTypedMessage(&freedom.Config{
					Firewall: []*freedom.FirewallConfig{{
						Action: freedom.RuleAction_Block,
						Delay:  &freedom.Range{},
					}},
				}),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		_ = server.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return port
}

func dialVLESSRawAddress(t *testing.T, serverPort net.Port, userID uuid.UUID, targetPort uint16, addrBytes []byte, withAddons bool, payload []byte) (stdnet.Conn, error) {
	t.Helper()
	conn, err := stdnet.DialTimeout("tcp", stdnet.JoinHostPort("127.0.0.1", serverPort.String()), 5*time.Second)
	if err != nil {
		return nil, err
	}
	wire := make([]byte, 0, 1+16+4+1+2+len(addrBytes)+len(payload))
	wire = append(wire, encoding.Version)
	wire = append(wire, userID.Bytes()...)
	if withAddons {
		// Non-zero addons length (protobuf field 2 Seed=[]byte{1}, Flow="") forces
		// decodePlainRequestHeaderFromFirst to fall back to readInlineRequestAddress.
		wire = append(wire, 3, 0x12, 0x01, 0x01)
	} else {
		wire = append(wire, 0) // addons length
	}
	wire = append(wire, byte(protocol.RequestCommandTCP))
	wire = binary.BigEndian.AppendUint16(wire, targetPort)
	wire = append(wire, addrBytes...)
	wire = append(wire, payload...)

	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(wire); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func TestVLESSIPv4MappedIPv6BlockedByFreedomAndRouter(t *testing.T) {
	userID := uuid.New()
	ipv4Wire := []byte{byte(protocol.AddressTypeIPv4), 127, 0, 0, 1}
	mappedWire := []byte{
		byte(protocol.AddressTypeIPv6),
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
		127, 0, 0, 1,
	}
	payload := []byte("ping-mapped")
	wantEcho := append([]byte{encoding.Version, 0}, payload...)

	variants := []struct {
		name       string
		addrBytes  []byte
		withAddons bool
	}{
		{name: "ipv4/plain", addrBytes: ipv4Wire, withAddons: false},
		{name: "mapped/plain", addrBytes: mappedWire, withAddons: false},
		{name: "mapped/addons", addrBytes: mappedWire, withAddons: true},
	}

	t.Run("open-allows-echo", func(t *testing.T) {
		targetAddr, _ := startLoopbackEchoTarget(t)
		serverPort := startMappedIPv6VLESSServer(t, userID, "open")
		for _, v := range variants {
			t.Run(v.name, func(t *testing.T) {
				conn, err := dialVLESSRawAddress(t, serverPort, userID, uint16(targetAddr.Port), v.addrBytes, v.withAddons, payload)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(wantEcho))
				if _, err := io.ReadFull(conn, got); err != nil {
					t.Fatalf("open control failed to echo: %v", err)
				}
				if !bytes.Equal(got, wantEcho) {
					t.Fatalf("echo = %x, want %x", got, wantEcho)
				}
			})
		}
	})

	t.Run("router-blocks-127.0.0.0/8", func(t *testing.T) {
		targetAddr, accepted := startLoopbackEchoTarget(t)
		serverPort := startMappedIPv6VLESSServer(t, userID, "router")
		for _, v := range variants {
			t.Run(v.name, func(t *testing.T) {
				before := accepted.Load()
				conn, err := dialVLESSRawAddress(t, serverPort, userID, uint16(targetAddr.Port), v.addrBytes, v.withAddons, payload)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 32)
				n, readErr := conn.Read(buf)
				if n != 0 || !errors.Is(readErr, io.EOF) {
					t.Fatalf("router block read = (%d bytes %x, %v), want (0, EOF)", n, buf[:n], readErr)
				}
				if accepted.Load() != before {
					t.Fatalf("target accepted %d unexpected connection(s) despite 127.0.0.0/8 router rule", accepted.Load()-before)
				}
			})
		}
	})

	t.Run("freedom-default-guard-blocks-private", func(t *testing.T) {
		targetAddr, accepted := startLoopbackEchoTarget(t)
		serverPort := startMappedIPv6VLESSServer(t, userID, "guard")
		for _, v := range variants {
			t.Run(v.name, func(t *testing.T) {
				before := accepted.Load()
				conn, err := dialVLESSRawAddress(t, serverPort, userID, uint16(targetAddr.Port), v.addrBytes, v.withAddons, payload)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				// defaultBlockPrivateRule holds the blocked connection rather than dialing target;
				// a bypass reaches the loopback echo server immediately and replies within milliseconds.
				if err := conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 32)
				n, readErr := conn.Read(buf)
				if n > 0 {
					t.Fatalf("freedom default guard bypassed: received %d bytes (%x)", n, buf[:n])
				}
				if !errors.Is(readErr, os.ErrDeadlineExceeded) {
					t.Fatalf("freedom default guard read err = %v, want deadline exceeded (connection held open)", readErr)
				}
				if accepted.Load() != before {
					t.Fatalf("target accepted %d unexpected connection(s) despite freedom default private guard", accepted.Load()-before)
				}
			})
		}
	})
}
