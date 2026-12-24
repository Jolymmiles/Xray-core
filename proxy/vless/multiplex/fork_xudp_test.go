package multiplex

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless"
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
func xudpServer(t *testing.T, user *protocol.MemoryUser, dispatched chan xudpDispatch) (*ServerWorker, *buf.Link) {
	t.Helper()
	serverUplink, serverDownlink := forkLinkPair()
	inbound := &session.Inbound{User: user}
	if user != nil {
		inbound.Source = net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 9}), 40000)
	}
	dispatch := func(ctx context.Context, dest net.Destination, link *buf.Link) error {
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

// xudpBinding is where one flow of a global ID is bound, read under the
// manager, flow and carrier locks.
type xudpBinding struct {
	carrier *carrier
	session uint16
	phase   byte
	// flow is the bound flow; a wanted binding with none matches any.
	flow *inboundFlow
}

func xudpBindings(globalID [8]byte) []xudpBinding {
	XUDPManager.Lock()
	defer XUDPManager.Unlock()
	var bindings []xudpBinding
	for _, x := range XUDPManager.Map {
		if x.GlobalID != globalID {
			continue
		}
		x.access.Lock()
		if s := x.binding; s != nil {
			s.parent.Lock()
			bindings = append(bindings, xudpBinding{s.parent, s.ID, s.phase, x})
			s.parent.Unlock()
		} else {
			bindings = append(bindings, xudpBinding{flow: x})
		}
		x.access.Unlock()
	}
	return bindings
}

// waitXUDPBindings waits until the flows of globalID are bound exactly as
// want, in any order: positive evidence that a frame was processed, where a
// wait for no dispatch only shows that none came in time.
func waitXUDPBindings(t *testing.T, globalID [8]byte, what string, want ...xudpBinding) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := xudpBindings(globalID)
		if sameXUDPBindings(got, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: bindings %+v, want %+v", what, got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func sameXUDPBindings(got, want []xudpBinding) bool {
	if len(got) != len(want) {
		return false
	}
	left := append([]xudpBinding(nil), want...)
	for _, b := range got {
		found := false
		for i, w := range left {
			if w.carrier == b.carrier && w.session == b.session && w.phase == b.phase && (w.flow == nil || w.flow == b.flow) {
				left = append(left[:i], left[i+1:]...)
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func openOn(w *ServerWorker, id uint16) xudpBinding {
	return xudpBinding{carrier: w.carrier, session: id, phase: outputOpen}
}

// flowOf returns the flow of globalID bound to a session of w.
func flowOf(t *testing.T, globalID [8]byte, w *ServerWorker) *inboundFlow {
	t.Helper()
	for _, b := range xudpBindings(globalID) {
		if b.carrier == w.carrier {
			return b.flow
		}
	}
	t.Fatal("no flow is bound to the connection")
	return nil
}

// sameFlow is binding with the flow it must keep: a rebind reuses its flow,
// it does not dispatch a new one.
func sameFlow(binding xudpBinding, flow *inboundFlow) xudpBinding {
	binding.flow = flow
	return binding
}

var xudpTarget = net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 53}), 53)

// A flow belongs to its user's ID: another user's session with the same
// global ID gets a flow of its own, and does not close the first binding.
func TestForkXUDPIsolatesTheFlowsOfDifferentUsers(t *testing.T) {
	globalID := newGlobalID()
	dispatched := make(chan xudpDispatch, 4)
	alice, aliceLink := xudpServer(t, vlessUser("alice", "11111111-1111-1111-1111-111111111111"), dispatched)
	bob, bobLink := xudpServer(t, vlessUser("bob", "22222222-2222-2222-2222-222222222222"), dispatched)

	common.Must(aliceLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	expectDispatch(t, dispatched, "alice", "alice")
	waitXUDPBindings(t, globalID, "alice's flow", openOn(alice, 1))
	common.Must(bobLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "b")))
	expectDispatch(t, dispatched, "bob", "bob, with alice's global ID")
	// Bob's binding opens while alice's stays open.
	waitXUDPBindings(t, globalID, "bob's session with alice's global ID", openOn(alice, 1), openOn(bob, 1))
}

// The same user rebinds its flow through another connection, also of
// another inbound (e.g. via a CDN after the direct connection broke).
func TestForkXUDPRebindsTheFlowOfTheSameUserThroughAnotherInbound(t *testing.T) {
	const id = "33333333-3333-3333-3333-333333333333"
	globalID := newGlobalID()
	dispatched := make(chan xudpDispatch, 4)
	direct, directLink := xudpServer(t, vlessUser("alice", id), dispatched)
	viaCDN, viaCDNLink := xudpServer(t, vlessUser("alice", id), dispatched)
	common.Must(directLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	expectDispatch(t, dispatched, "alice", "alice")
	waitXUDPBindings(t, globalID, "alice's flow", openOn(direct, 1))
	flow := flowOf(t, globalID, direct)
	common.Must(viaCDNLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "b")))
	// The same flow, now bound through the other inbound: no second flow.
	waitXUDPBindings(t, globalID, "alice through another inbound", sameFlow(openOn(viaCDN, 1), flow))
}

// Without a user, a flow belongs to the connection that opened it.
func TestForkXUDPIsolatesTheFlowsOfConnectionsWithoutAUser(t *testing.T) {
	globalID := newGlobalID()
	dispatched := make(chan xudpDispatch, 4)
	first, firstLink := xudpServer(t, nil, dispatched)
	second, secondLink := xudpServer(t, nil, dispatched)
	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	expectDispatch(t, dispatched, "no user", "the first connection")
	waitXUDPBindings(t, globalID, "the first connection's flow", openOn(first, 1))
	common.Must(secondLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "b")))
	expectDispatch(t, dispatched, "no user", "another connection without a user")
	waitXUDPBindings(t, globalID, "another connection without a user", openOn(first, 1), openOn(second, 1))
	firstFlow, secondFlow := flowOf(t, globalID, first), flowOf(t, globalID, second)
	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(2, globalID, xudpTarget, "c")))
	// The first connection's new session rebinds its own flow; the second
	// connection's flow keeps its binding.
	waitXUDPBindings(t, globalID, "a new session of the first connection",
		sameFlow(openOn(first, 2), firstFlow), sameFlow(openOn(second, 1), secondFlow))
}

// expectRefusal reads the next frame on link and wants the END of session id
// with the error option, which a refused session's client waits for.
func expectRefusal(t *testing.T, frames chan serverFrame, id uint16, what string) {
	t.Helper()
	end := nextFrame(t, frames, "the END of "+what).meta
	if end.SessionID != id || end.SessionStatus != SessionStatusEnd || !end.Option.Has(OptionError) {
		t.Fatalf("%s got %+v, want an END of session %d with the error option", what, end, id)
	}
}

// A rebind names the flow's target: a session that names another one is
// refused with an END and leaves the flow with its binding.
func TestForkXUDPRefusesARebindToAnotherTarget(t *testing.T) {
	const id = "44444444-4444-4444-4444-444444444444"
	globalID := newGlobalID()
	dispatched := make(chan xudpDispatch, 4)
	first, firstLink := xudpServer(t, vlessUser("alice", id), dispatched)
	second, secondLink := xudpServer(t, vlessUser("alice", id), dispatched)
	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	expectDispatch(t, dispatched, "alice", "alice")
	waitXUDPBindings(t, globalID, "alice's flow", openOn(first, 1))
	flow := flowOf(t, globalID, first)
	other := net.UDPDestination(net.DomainAddress("other.example"), 53)
	frames := serveFrames(&testCarrier{up: secondLink.Reader.(*pipe.Reader)})
	common.Must(secondLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, other, "b")))
	expectRefusal(t, frames, 1, "a rebind to another target")
	// The worker reads its frames in order: once a later flow of the second
	// connection opens, the refused rebind has been handled.
	probe := newGlobalID()
	common.Must(secondLink.Writer.WriteMultiBuffer(xudpOpening(2, probe, xudpTarget, "p")))
	expectDispatch(t, dispatched, "alice", "a later flow of the second connection")
	waitXUDPBindings(t, probe, "a later flow of the second connection", openOn(second, 2))
	waitXUDPBindings(t, globalID, "a rebind to another target", sameFlow(openOn(first, 1), flow))
	if first.ActiveConnections() != 1 || second.ActiveConnections() != 1 {
		t.Fatalf("after a rebind to another target: first has %d sessions, second %d; want 1 and 1 (the later flow)", first.ActiveConnections(), second.ActiveConnections())
	}
}

// A rebind that finds the flow's binding still starting is refused with an
// END, and that binding opens as if nothing had happened.
func TestXUDPRebindOfAStartingBindingIsRefusedWithAnEND(t *testing.T) {
	const id = "45454545-4545-4545-4545-454545454545"
	start := startFlowDispatch
	startFlowDispatch = func(dispatch func()) { dispatch() }
	t.Cleanup(func() { startFlowDispatch = start })
	t.Cleanup(func() { sweepXUDP(time.Now().Add(2 * time.Minute)) })
	// The first packet of the flow, two bytes, is held as it is counted.
	counter := &heldCounter{make(chan struct{}), make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(counter.release) })
	defer unblock()
	open := func(dispatch func(context.Context, net.Destination, *buf.Link) error) (*ServerWorker, *buf.Link) {
		server, client := forkLinkPair()
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{User: vlessUser("alice", id)})
		w := NewServerWorker(ctx, dispatch, server)
		t.Cleanup(func() { common.Close(client.Writer); w.Close() })
		return w, client
	}
	first, firstLink := open(func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		link.Reader.(*inboundFlow).SetUplinkCounter(counter)
		return noopDispatch(ctx, dest, link)
	})
	second, secondLink := open(noopDispatch)

	globalID := newGlobalID()
	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "aa")))
	select {
	case <-counter.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the flow's first packet was not taken")
	}
	starting := xudpBinding{carrier: first.carrier, session: 1, phase: outputStarting}
	waitXUDPBindings(t, globalID, "the flow while it starts", starting)
	flow := flowOf(t, globalID, first)

	frames := serveFrames(&testCarrier{up: secondLink.Reader.(*pipe.Reader)})
	common.Must(secondLink.Writer.WriteMultiBuffer(xudpOpening(7, globalID, xudpTarget, "b")))
	expectRefusal(t, frames, 7, "a rebind of a starting binding")
	waitXUDPBindings(t, globalID, "the flow after the refusal", sameFlow(starting, flow))
	if second.Closed() || second.ActiveConnections() != 0 {
		t.Fatalf("the refused rebind left its connection closed %v with %d sessions, want it open with none", second.Closed(), second.ActiveConnections())
	}
	unblock()
	waitXUDPBindings(t, globalID, "the flow once it has started", sameFlow(openOn(first, 1), flow))
}

// Neither a session's END nor the end of its connection ends the upload of an
// XUDP flow, as they do a plain session's: the next session takes it on.
func TestForkXUDPFlowOutlivesTheEndsOfItsSessions(t *testing.T) {
	const id = "47474747-4747-4747-4747-474747474747"
	t.Cleanup(func() { sweepXUDP(time.Now().Add(2 * time.Minute)) })
	globalID := newGlobalID()
	dispatched := make(chan xudpDispatch, 4)
	first, firstLink := xudpServer(t, vlessUser("alice", id), dispatched)
	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	expectDispatch(t, dispatched, "alice", "the flow")
	waitXUDPBindings(t, globalID, "the flow", openOn(first, 1))
	flow := flowOf(t, globalID, first)

	common.Must(firstLink.Writer.WriteMultiBuffer(endFrame(1, false)))
	waitXUDPBindings(t, globalID, "the flow after an END", xudpBinding{flow: flow})
	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(2, globalID, xudpTarget, "b")))
	waitXUDPBindings(t, globalID, "the flow in a second session", sameFlow(openOn(first, 2), flow))

	common.Must(common.Close(firstLink.Writer))
	<-first.WaitClosed()
	second, secondLink := xudpServer(t, vlessUser("alice", id), dispatched)
	common.Must(secondLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "c")))
	waitXUDPBindings(t, globalID, "the flow on a second connection", sameFlow(openOn(second, 1), flow))
	second.Close()
	<-second.WaitClosed() // so that the sweep finds the flow unbound
}

// A flow is dispatched for as long as it lasts, not for as long as the
// connection that opened it: the end of that connection, as of a removed
// user's, does not cancel the flow's context. A flow that no session binds
// again expires, which ends its dispatch and the context with it, and so
// what the dispatcher keeps while the context lasts.
func TestXUDPFlowContextEndsWithItsDispatch(t *testing.T) {
	server, client := forkLinkPair()
	connection, closeConnection := context.WithCancel(session.ContextWithInbound(context.Background(), &session.Inbound{
		User: vlessUser("alice", "46464646-4646-4646-4646-464646464646"),
	}))
	defer closeConnection()
	flow := make(chan context.Context, 1)
	w := NewServerWorker(connection, func(ctx context.Context, _ net.Destination, link *buf.Link) error {
		flow <- ctx
		_ = buf.Copy(link.Reader, buf.Discard)
		return nil
	}, server)
	globalID := newGlobalID()
	common.Must(client.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	waitXUDPBindings(t, globalID, "the flow", openOn(w, 1))
	closeConnection()
	<-w.WaitClosed()
	waitXUDPBindings(t, globalID, "the flow of a closed connection", xudpBinding{})
	ctx := <-flow
	if err := ctx.Err(); err != nil {
		t.Fatalf("the flow's context ended with the connection that opened it: %v", err)
	}
	sweepXUDP(time.Now().Add(2 * time.Minute))
	waitXUDPBindings(t, globalID, "the flow after it expired")
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the flow's context outlives its dispatch")
	}
}
