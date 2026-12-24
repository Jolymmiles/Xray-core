package inbound

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

// endedUpload is what a Mux.Cool client sends for a session that it opens
// and ends.
func endedUpload() string {
	b := buf.New()
	defer b.Release()
	common.Must(multiplex.FrameMetadata{SessionID: 1, SessionStatus: multiplex.SessionStatusNew, Target: X.TCPDestination(X.LocalHostIP, 80)}.WriteTo(b))
	common.Must(multiplex.FrameMetadata{SessionID: 1, SessionStatus: multiplex.SessionStatusEnd}.WriteTo(b))
	return string(b.Bytes())
}

// A Mux.Cool session that its client ended outlasts its connection, to
// deliver its upload. RemoveUser still ends it, as it does a connection.
func TestRemoveUserEndsAnUploadThatOutlastsItsConnection(t *testing.T) {
	handler := newRevokeHandler(t, new(vless.MemoryValidator), &revokeOutboundManager{})
	victim := newRevokeUser(t, "victim@example.com", "")
	addRevokeUsers(t, handler, victim)
	dispatcher := &contextDispatcher{dispatched: make(chan string, 1), canceled: make(chan string, 1)}

	connection := startRevokeConnection(t, handler, dispatcher, victim, protocol.RequestCommandMux, endedUpload())
	receive(t, dispatcher.dispatched, victim.Email, "the session")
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
	receive(t, dispatcher.canceled, victim.Email, "the session of the removed user")
}
