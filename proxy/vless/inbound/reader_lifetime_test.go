package inbound

import (
	"context"
	stdnet "net"
	"testing"
	"time"

	dispatcherapp "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/outbound"
	outboundapp "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
	"google.golang.org/protobuf/proto"
)

// enteringDispatcher reports when Process hands its link on.
type enteringDispatcher struct {
	routing.Dispatcher
	entered chan struct{}
}

func (d *enteringDispatcher) DispatchLink(ctx context.Context, dest X.Destination, link *buf.Link) error {
	close(d.entered)
	return d.Dispatcher.DispatchLink(ctx, dest, link)
}

// muxOpening is a Mux.Cool frame that opens a TCP session with data.
func muxOpening() string {
	frame := buf.New()
	defer frame.Release()
	common.Must((multiplex.FrameMetadata{
		SessionID: 1, SessionStatus: multiplex.SessionStatusNew, Option: multiplex.OptionData,
		Target: X.TCPDestination(X.DomainAddress("example.com"), 443),
	}).WriteTo(frame))
	common.Must2(frame.Write([]byte{0, 1, 'x'}))
	return frame.String()
}

// TestRemoveUserEndsAMuxCarrierWithoutRacingItsReader removes the user of a
// Mux.Cool carrier that the VLESS inbound serves with the multiplex engine.
// Process returns on the canceled context while the engine can still read
// through Process's reader; -race reports it if Process releases that
// reader's buffers.
func TestRemoveUserEndsAMuxCarrierWithoutRacingItsReader(t *testing.T) {
	validator := new(vless.MemoryValidator)
	handler := newRevokeHandler(t, validator, &revokeOutboundManager{})
	victim := newRevokeUser(t, "victim@example.com", "")
	addRevokeUsers(t, handler, victim)
	dispatcher := &enteringDispatcher{Dispatcher: newRevokeDispatcher(), entered: make(chan struct{})}

	connection := startRevokeConnection(t, handler, dispatcher, victim, protocol.RequestCommandMux, muxOpening())
	select {
	case <-dispatcher.entered:
	case <-time.After(revokeWait):
		t.Fatal("the carrier's session was not dispatched")
	}
	if err := handler.RemoveUser(context.Background(), victim.Email); err != nil {
		t.Fatal(err)
	}
	connection.requireEnded(t, "Mux.Cool carrier of the removed user")
}

// defaultHandlerManager serves one default outbound handler.
type defaultHandlerManager struct {
	revokeOutboundManager
	handler outbound.Handler
}

func (m *defaultHandlerManager) GetDefaultHandler() outbound.Handler { return m.handler }

// TestRemoveUserEndsATCPConnectionWithoutRacingItsReader removes the user of
// a plain TCP request relayed by the real dispatcher and a Freedom outbound
// to a loopback listener. The outbound's copy can still read through
// Process's reader after Process returns on the canceled context.
func TestRemoveUserEndsATCPConnectionWithoutRacingItsReader(t *testing.T) {
	validator := new(vless.MemoryValidator)
	handler := newRevokeHandler(t, validator, &revokeOutboundManager{})
	victim := newRevokeUser(t, "victim@example.com", "")
	addRevokeUsers(t, handler, victim)

	target, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan stdnet.Conn, 1)
	acceptDone := make(chan struct{})
	t.Cleanup(func() {
		target.Close()
		select {
		case <-acceptDone:
		case <-time.After(revokeWait):
			t.Error("the target's Accept did not return")
		}
		select {
		case conn := <-accepted:
			conn.Close()
		default:
		}
	})
	go func() {
		defer close(acceptDone)
		if conn, err := target.Accept(); err == nil {
			accepted <- conn
		}
	}()

	rt := runtime.NewInstance(context.Background())
	rt.Policy = handler.policyManager
	createFreedom := func(ctx context.Context, message *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
		config := new(freedom.Config)
		if err := proto.Unmarshal(message.Value, config); err != nil {
			return nil, nil, err
		}
		h, err := freedom.New(ctx, config)
		return h, config, err
	}
	outbound, err := outboundapp.NewHandler(rt.Ctx, &configpb.OutboundHandlerConfig{
		ProxySettings: serial.ToTypedMessage(&freedom.Config{
			Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
			DestinationOverride: &freedom.DestinationOverride{Server: &protocol.ServerEndpoint{
				Port: uint32(target.Addr().(*stdnet.TCPAddr).Port),
			}},
		}),
	}, rt.Policy, nil, createFreedom)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := outbound.Close(); err != nil {
			t.Error(err)
		}
	})
	dispatcher := new(dispatcherapp.DefaultDispatcher)
	dispatcher.Init(&defaultHandlerManager{handler: outbound}, nil, handler.policyManager, nil, nil)

	connection := startRevokeConnection(t, handler, dispatcher, victim, protocol.RequestCommandTCP, "")
	select {
	case upstream := <-accepted:
		t.Cleanup(func() { upstream.Close() })
	case <-time.After(revokeWait):
		t.Fatal("Freedom did not connect to the target")
	}
	if err := handler.RemoveUser(context.Background(), victim.Email); err != nil {
		t.Fatal(err)
	}
	connection.requireEnded(t, "TCP connection of the removed user")
}

// The transports Freedom dials with in these tests; core registers them
// otherwise, and these tests cannot import core, which imports this package.
func init() {
	internet.Transports = map[string]internet.Transport{
		"raw": {NewConfig: func() interface{} { return new(raw.Config) }, NewDialer: internet.DialerFromFunc(raw.Dial), Listen: raw.ListenTCP},
	}
}
