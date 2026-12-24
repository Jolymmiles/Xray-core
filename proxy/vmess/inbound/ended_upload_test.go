package inbound

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

// heldDispatcher holds each session until its context ends.
type heldDispatcher struct{ dispatched, canceled chan string }

func (*heldDispatcher) Dispatch(context.Context, net.Destination) (*buf.Link, error) {
	return nil, errors.New("unexpected Dispatch call")
}

func (d *heldDispatcher) DispatchLink(ctx context.Context, target net.Destination, _ *buf.Link) error {
	d.dispatched <- target.NetAddr()
	<-ctx.Done()
	d.canceled <- target.NetAddr()
	return nil
}

func (*heldDispatcher) Start() error { return nil }
func (*heldDispatcher) Close() error { return nil }

// A Mux.Cool session that its client ended outlasts its connection, to
// deliver its upload. RemoveUser still ends it, as it does a connection.
func TestRemoveUserEndsAnUploadThatOutlastsItsConnection(t *testing.T) {
	victim := newRevokeUser(t, "victim@example.com")
	handler := newRevokeHandler(t, victim)
	dispatcher := &heldDispatcher{dispatched: make(chan string, 1), canceled: make(chan string, 1)}
	target := net.TCPDestination(net.LocalHostIP, 80)
	frames := buf.New()
	defer frames.Release()
	common.Must(multiplex.FrameMetadata{SessionID: 1, SessionStatus: multiplex.SessionStatusNew, Target: target}.WriteTo(frames))
	common.Must(multiplex.FrameMetadata{SessionID: 1, SessionStatus: multiplex.SessionStatusEnd}.WriteTo(frames))

	connection := startRevokeConnection(t, handler, dispatcher, false)
	connection.openCommand(t, victim, protocol.RequestCommandMux, string(frames.Bytes()))
	receive(t, dispatcher.dispatched, target.NetAddr(), "the session")
	common.Must(connection.client.Close())
	select {
	case <-connection.done:
	case <-time.After(revokeWait):
		t.Fatal("Process outlasts its connection")
	}
	select {
	case <-dispatcher.canceled:
		t.Fatal("the session that its client had ended was canceled with its connection")
	case <-time.After(100 * time.Millisecond):
	}
	if err := handler.RemoveUser(context.Background(), victim.Email); err != nil {
		t.Fatal(err)
	}
	receive(t, dispatcher.canceled, target.NetAddr(), "the session of the removed user")
}
