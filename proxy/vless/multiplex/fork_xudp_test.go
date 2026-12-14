package multiplex

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
)

// Ported from the fork's common/mux runtime_test.go and xudp_runtime_test.go
// (TestRuntimeXUDPKeyUsesAuthenticatedReusablePrincipal,
// TestXUDPRuntimeIsolatesNonReusableWorkers and
// TestXUDPRuntimeRejectsDestinationMismatchWithoutMovingPresence). The fork
// keys an XUDP flow by the authenticated user and the global ID; a global ID
// alone must not let one user's session take over another user's flow.

type xudpDispatch struct {
	email string
	dest  net.Destination
}

// vlessUser is a user as one VLESS inbound's validator holds it: another
// inbound holds an object of its own for the same ID.
func vlessUser(email, id string) *protocol.MemoryUser {
	account, err := (&vless.Account{Id: id}).AsAccount()
	common.Must(err)
	return &protocol.MemoryUser{Email: email, Account: account}
}

// xudpServer is a server worker for one connection of user (nil for none)
// whose dispatches are reported on dispatched.
func xudpServer(t *testing.T, user *protocol.MemoryUser, dispatched chan xudpDispatch) (*ServerWorker, *transport.Link) {
	t.Helper()
	serverUplink, serverDownlink := forkLinkPair()
	inbound := &session.Inbound{User: user}
	if user != nil {
		inbound.Source = net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 9}), 40000)
	}
	dispatch := func(ctx context.Context, dest net.Destination, link *transport.Link) error {
		email := "no user"
		if u := session.InboundFromContext(ctx).User; u != nil {
			email = u.Email
		}
		dispatched <- xudpDispatch{email, dest}
		return noopDispatch(ctx, dest, link)
	}
	worker := NewServerWorker(session.ContextWithInbound(context.Background(), inbound), dispatch, serverUplink)
	t.Cleanup(func() { common.Close(serverDownlink.Writer); worker.Close() })
	return worker, serverDownlink
}

func xudpOpening(id uint16, globalID [8]byte, target net.Destination, payload string) buf.MultiBuffer {
	frame := buf.New()
	frame.UDP = &target // the writer adds the global ID to a user's packet only
	common.Must((FrameMetadata{
		SessionID: id, SessionStatus: SessionStatusNew, Target: target, Option: OptionData, GlobalID: globalID,
	}).WriteTo(frame))
	common.Must2(frame.Write(binary.BigEndian.AppendUint16(nil, uint16(len(payload)))))
	return buf.MultiBuffer{frame, buf.FromBytes([]byte(payload))}
}

func newGlobalID() (id [8]byte) {
	common.Must2(rand.Read(id[:]))
	return id
}

func expectDispatch(t *testing.T, dispatched chan xudpDispatch, email, what string) {
	t.Helper()
	select {
	case got := <-dispatched:
		if got.email != email {
			t.Fatalf("%s: dispatched for %q, want %q", what, got.email, email)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: no flow of its own was dispatched", what)
	}
}

func expectNoDispatch(t *testing.T, dispatched chan xudpDispatch, what string) {
	t.Helper()
	select {
	case got := <-dispatched:
		t.Fatalf("%s: a new flow was dispatched for %q, want the existing one", what, got.email)
	case <-time.After(300 * time.Millisecond):
	}
}

var xudpTarget = net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 53}), 53)

// A flow belongs to its user's ID: another user's session with the same
// global ID gets a flow of its own, and does not close the first binding.
func TestForkXUDPIsolatesTheFlowsOfDifferentUsers(t *testing.T) {
	globalID := newGlobalID()
	dispatched := make(chan xudpDispatch, 4)
	alice, aliceLink := xudpServer(t, vlessUser("alice", "11111111-1111-1111-1111-111111111111"), dispatched)
	_, bobLink := xudpServer(t, vlessUser("bob", "22222222-2222-2222-2222-222222222222"), dispatched)

	common.Must(aliceLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	expectDispatch(t, dispatched, "alice", "alice")
	common.Must(bobLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "b")))
	expectDispatch(t, dispatched, "bob", "bob, with alice's global ID")
	alice.RLock()
	aliceSession := alice.sessions[1]
	alice.RUnlock()
	if aliceSession == nil || aliceSession.phase != outputOpen {
		t.Fatal("bob's session closed alice's binding of her flow")
	}
}

// The same user rebinds its flow through another connection, also of
// another inbound (e.g. via a CDN after the direct connection broke).
func TestForkXUDPRebindsTheFlowOfTheSameUserThroughAnotherInbound(t *testing.T) {
	const id = "33333333-3333-3333-3333-333333333333"
	globalID := newGlobalID()
	dispatched := make(chan xudpDispatch, 4)
	_, direct := xudpServer(t, vlessUser("alice", id), dispatched)
	_, viaCDN := xudpServer(t, vlessUser("alice", id), dispatched)
	common.Must(direct.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	expectDispatch(t, dispatched, "alice", "alice")
	common.Must(viaCDN.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "b")))
	expectNoDispatch(t, dispatched, "alice through another inbound")
}

// Without a user, a flow belongs to the connection that opened it.
func TestForkXUDPIsolatesTheFlowsOfConnectionsWithoutAUser(t *testing.T) {
	globalID := newGlobalID()
	dispatched := make(chan xudpDispatch, 4)
	_, first := xudpServer(t, nil, dispatched)
	_, second := xudpServer(t, nil, dispatched)
	common.Must(first.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	expectDispatch(t, dispatched, "no user", "the first connection")
	common.Must(second.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "b")))
	expectDispatch(t, dispatched, "no user", "another connection without a user")
	common.Must(first.Writer.WriteMultiBuffer(xudpOpening(2, globalID, xudpTarget, "c")))
	expectNoDispatch(t, dispatched, "a new session of the first connection")
}

// A rebind names the flow's target: a session that names another one is
// refused and leaves the flow with its binding.
func TestForkXUDPRefusesARebindToAnotherTarget(t *testing.T) {
	const id = "44444444-4444-4444-4444-444444444444"
	globalID := newGlobalID()
	dispatched := make(chan xudpDispatch, 4)
	first, firstLink := xudpServer(t, vlessUser("alice", id), dispatched)
	second, secondLink := xudpServer(t, vlessUser("alice", id), dispatched)
	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	expectDispatch(t, dispatched, "alice", "alice")
	other := net.UDPDestination(net.DomainAddress("other.example"), 53)
	common.Must(secondLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, other, "b")))
	expectNoDispatch(t, dispatched, "a rebind to another target")
	if first.ActiveConnections() != 1 || second.ActiveConnections() != 0 {
		t.Fatalf("after a rebind to another target: first has %d sessions, second %d; want 1 and 0", first.ActiveConnections(), second.ActiveConnections())
	}
}
