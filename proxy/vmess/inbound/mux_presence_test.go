package inbound

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	stdnet "net"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	corenet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
	"github.com/xtls/xray-core/transport"
)

// vmessModeDispatcher reports the presence mode of every link it is given.
type vmessModeDispatcher struct {
	modes chan session.PresenceMode
}

func (*vmessModeDispatcher) Type() interface{} { return routing.DispatcherType() }
func (*vmessModeDispatcher) Start() error      { return nil }
func (*vmessModeDispatcher) Close() error      { return nil }
func (*vmessModeDispatcher) PresenceProvider() session.PresenceProvider {
	return vmessPresenceProvider{}
}

func (*vmessModeDispatcher) Dispatch(context.Context, corenet.Destination) (*transport.Link, error) {
	return nil, errors.New("unexpected Dispatch call")
}

func (d *vmessModeDispatcher) DispatchLink(ctx context.Context, _ corenet.Destination, _ *transport.Link) error {
	d.modes <- session.PresenceModeFromContext(ctx)
	return nil
}

// An XUDP flow outlives the Mux.Cool connection that opened it, so the flow,
// not the dispatcher, counts its user online (docs/FORK.md): the inbound
// gives the multiplex engine the user's presence scope.
func TestVMessMuxXUDPFlowTakesPresenceFromTheDispatcher(t *testing.T) {
	id := uuid.New()
	account, err := (&vmess.Account{
		Id:               id.String(),
		SecuritySettings: &protocol.SecurityConfig{Type: protocol.SecurityType_AES128_GCM},
	}).AsAccount()
	common.Must(err)
	user := &protocol.MemoryUser{Email: "xudp@example.com", Account: account}
	handler := &Handler{
		policyManager:  policy.DefaultManager{},
		clients:        vmess.NewTimedUserValidator(),
		usersByEmail:   newUserByEmail(&DefaultConfig{}),
		sessionHistory: encoding.NewSessionHistory(),
	}
	t.Cleanup(func() { _ = handler.Close() })
	common.Must(handler.AddUser(context.Background(), user))

	serverPipe, clientConn := stdnet.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	serverConn := &vmessPresenceConn{
		Conn:   serverPipe,
		remote: &stdnet.TCPAddr{IP: stdnet.ParseIP("198.51.100.7"), Port: 12345},
		local:  &stdnet.TCPAddr{IP: stdnet.ParseIP("203.0.113.10"), Port: 443},
	}
	ctx := session.ContextWithConnection(context.Background(), 1, session.Inbound{
		Source:       corenet.TCPDestination(corenet.ParseAddress("198.51.100.7"), 12345),
		PhysicalPeer: netip.MustParseAddr("192.0.2.9"),
	}, session.Outbound{}, session.Content{})
	dispatcher := &vmessModeDispatcher{modes: make(chan session.PresenceMode, 1)}
	go func() { _ = handler.Process(ctx, corenet.Network_TCP, serverConn, dispatcher) }()
	go func() { _, _ = io.Copy(io.Discard, clientConn) }()

	request := &protocol.RequestHeader{
		Version: 1, User: user, Command: protocol.RequestCommandMux,
		Address:  corenet.DomainAddress("v1.mux.cool"),
		Security: protocol.SecurityType_AES128_GCM,
		Option:   protocol.RequestOptionChunkStream,
	}
	clientSession := encoding.NewClientSession(context.Background(), 0)
	common.Must(clientSession.EncodeRequestHeader(request, clientConn))
	bodyWriter, err := clientSession.EncodeRequestBody(request, clientConn)
	common.Must(err)

	var globalID [8]byte
	common.Must2(rand.Read(globalID[:]))
	target := corenet.UDPDestination(corenet.ParseAddress("192.0.2.53"), 53)
	frame := buf.New()
	frame.UDP = &target
	common.Must((multiplex.FrameMetadata{
		SessionID: 1, SessionStatus: multiplex.SessionStatusNew, Option: multiplex.OptionData,
		Target: target, GlobalID: globalID,
	}).WriteTo(frame))
	common.Must2(frame.Write(binary.BigEndian.AppendUint16(nil, 1)))
	common.Must2(frame.Write([]byte{'x'}))
	common.Must(bodyWriter.WriteMultiBuffer(buf.MultiBuffer{frame}))

	select {
	case mode := <-dispatcher.modes:
		if mode != session.PresenceModeExternal {
			t.Fatalf("the XUDP flow was dispatched with presence mode %d, want External", mode)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the XUDP flow was not dispatched")
	}
}
