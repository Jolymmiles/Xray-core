package inbound

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	stdnet "net"
	"net/netip"
	"testing"
	"time"

	policyapp "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/transport"
)

// modeDispatcher reports the presence mode of every link it is given and
// holds the link until the test ends.
type modeDispatcher struct {
	provider session.PresenceProvider
	modes    chan session.PresenceMode
}

func (d *modeDispatcher) PresenceProvider() session.PresenceProvider { return d.provider }

func (*modeDispatcher) Dispatch(context.Context, X.Destination) (*transport.Link, error) {
	return nil, fmt.Errorf("unexpected Dispatch call")
}

func (d *modeDispatcher) DispatchLink(ctx context.Context, _ X.Destination, _ *transport.Link) error {
	d.modes <- session.PresenceModeFromContext(ctx)
	return nil
}

func (*modeDispatcher) Start() error      { return nil }
func (*modeDispatcher) Close() error      { return nil }
func (*modeDispatcher) Type() interface{} { return routing.DispatcherType() }

// xudpMuxOpening is a Mux.Cool frame that opens an XUDP session with data.
func xudpMuxOpening(t *testing.T) string {
	t.Helper()
	var globalID [8]byte
	common.Must2(rand.Read(globalID[:]))
	target := X.UDPDestination(X.ParseAddress("192.0.2.53"), 53)
	frame := buf.New()
	defer frame.Release()
	frame.UDP = &target
	common.Must((multiplex.FrameMetadata{
		SessionID: 1, SessionStatus: multiplex.SessionStatusNew, Option: multiplex.OptionData,
		Target: target, GlobalID: globalID,
	}).WriteTo(frame))
	common.Must2(frame.Write(binary.BigEndian.AppendUint16(nil, 1)))
	common.Must2(frame.Write([]byte{'x'}))
	return frame.String()
}

// An XUDP flow outlives the Mux.Cool connection that opened it, so the flow,
// not the dispatcher, counts its user online (docs/FORK.md): the inbound
// gives the multiplex engine the user's presence scope, and the engine
// dispatches the flow with external presence.
func TestVLESSMuxXUDPFlowTakesPresenceFromTheDispatcher(t *testing.T) {
	const userID = "10112233-4455-6677-8899-aabbccddeeff"
	account, err := (&vless.Account{Id: userID}).AsAccount()
	common.Must(err)
	user := &protocol.MemoryUser{Email: "xudp@example.com", Account: account}
	validator := new(vless.MemoryValidator)
	common.Must(validator.Add(user))
	policyManager, err := policyapp.New(context.Background(), &policyapp.Config{})
	common.Must(err)
	handler := &Handler{policyManager: policyManager, validator: validator, ctx: context.Background()}
	dispatcher := &modeDispatcher{provider: vlessPresenceProvider{}, modes: make(chan session.PresenceMode, 1)}

	serverPipe, client := stdnet.Pipe()
	server := &noReadDeadlineConnection{Conn: serverPipe}
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	ctx := c.ContextWithID(context.Background(), 1)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	ctx = session.ContextWithInbound(ctx, &session.Inbound{
		Source:       X.TCPDestination(X.ParseAddress("198.51.100.7"), 12345),
		PhysicalPeer: netip.MustParseAddr("192.0.2.9"),
		Local:        X.TCPDestination(X.LocalHostIP, 443),
	})
	ctx = session.ContextWithContent(ctx, &session.Content{})
	go func() { _ = handler.Process(ctx, X.Network_TCP, server, dispatcher) }()
	go func() {
		if err := encoding.EncodeRequestHeader(client, &protocol.RequestHeader{
			Version: encoding.Version, User: user, Command: protocol.RequestCommandMux,
		}, &encoding.Addons{}); err != nil {
			return
		}
		_, _ = io.WriteString(client, xudpMuxOpening(t))
	}()
	go func() { _, _ = io.Copy(io.Discard, client) }()

	select {
	case mode := <-dispatcher.modes:
		if mode != session.PresenceModeExternal {
			t.Fatalf("the XUDP flow was dispatched with presence mode %d, want External", mode)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the XUDP flow was not dispatched")
	}
}
