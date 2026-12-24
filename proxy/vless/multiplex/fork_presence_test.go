package multiplex

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	presencefixture "github.com/xtls/xray-core/testing/presence"
)

// Ported from the fork's common/mux stats_service_presence_test.go. The worker
// holds a presence lease for each plain session until it ends and for each
// XUDP flow while bound. A rebind moves the lease to the new connection's IP
// without a gap. A cached flow with no binding counts no one.

type presenceDispatch struct {
	mode session.PresenceMode
}

func presenceServer(t *testing.T, scope session.PresenceScope, user string, modes chan presenceDispatch) (*ServerWorker, *buf.Link) {
	t.Helper()
	serverUplink, serverDownlink := forkLinkPair()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{User: vlessUser("alice", user)})
	worker := NewServerWorkerWithPresence(ctx, func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		modes <- presenceDispatch{session.PresenceModeFromContext(ctx)}
		return noopDispatch(ctx, dest, link)
	}, serverUplink, scope, nil)
	t.Cleanup(func() { common.Close(serverDownlink.Writer); worker.Close() })
	return worker, serverDownlink
}

func receiveMode(t *testing.T, modes chan presenceDispatch) session.PresenceMode {
	t.Helper()
	select {
	case d := <-modes:
		return d.mode
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was dispatched")
		return 0
	}
}

func TestForkXUDPPresenceFollowsTheBindingOfItsFlow(t *testing.T) {
	const id = "66666666-6666-6666-6666-666666666666"
	fixture := presencefixture.New(t)
	modes := make(chan presenceDispatch, 4)
	globalID := newGlobalID()
	first, firstLink := presenceServer(t, fixture.Scope(t, "xudp@example.com", "192.0.2.10"), id, modes)
	_, secondLink := presenceServer(t, fixture.Scope(t, "xudp@example.com", "198.51.100.20"), id, modes)

	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	if mode := receiveMode(t, modes); mode != session.PresenceModeExternal {
		t.Fatalf("an XUDP flow was dispatched with presence mode %d, want External", mode)
	}
	fixture.WaitIPs(t, "xudp@example.com", "192.0.2.10")

	common.Must(secondLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "b")))
	fixture.WaitIPs(t, "xudp@example.com", "198.51.100.20")

	first.Close()
	<-first.WaitClosed()
	fixture.AssertIPs(t, "xudp@example.com", "198.51.100.20")

	common.Close(secondLink.Writer)
	fixture.WaitIPs(t, "xudp@example.com")
	sweepXUDP(time.Now().Add(2 * time.Minute))
	fixture.AssertIPs(t, "xudp@example.com")
}

// Ported from the fork's common/mux TestLegacyMuxStatsServiceTracksTCPAndPacketUDP.
// A plain session counts its user online while it lasts, not while its mux
// connection does: the worker owns the session's presence and dispatches it
// with external presence, where the dispatcher would hold a lease on the
// connection's context for every session the connection ever carried.
func TestForkPlainSessionsCountTheirUserWhileTheyLast(t *testing.T) {
	for _, target := range []net.Destination{
		net.TCPDestination(net.DomainAddress("example.com"), 443),
		net.UDPDestination(net.DomainAddress("example.com"), 53),
	} {
		t.Run(target.Network.String(), func(t *testing.T) {
			fixture := presencefixture.New(t)
			modes := make(chan presenceDispatch, 4)
			worker, link := presenceServer(t, fixture.Scope(t, "mux@example.com", "192.0.2.44"), "77777777-7777-7777-7777-777777777777", modes)
			frame := responseFrame(1, "payload")
			frame[0].Clear()
			common.Must((FrameMetadata{SessionID: 1, SessionStatus: SessionStatusNew, Target: target, Option: OptionData}).WriteTo(frame[0]))
			common.Must2(frame[0].Write([]byte{0, 7}))
			common.Must(link.Writer.WriteMultiBuffer(frame))
			if mode := receiveMode(t, modes); mode != session.PresenceModeExternal {
				t.Fatalf("a plain session was dispatched with presence mode %d, want External", mode)
			}
			fixture.WaitIPs(t, "mux@example.com", "192.0.2.44")

			common.Must(link.Writer.WriteMultiBuffer(endFrame(1, false)))
			fixture.WaitIPs(t, "mux@example.com")
			if worker.Closed() {
				t.Fatal("the mux connection ended with its session")
			}
		})
	}
}

// A connection without a tracked user leaves presence to the dispatcher.
func TestForkUntrackedSessionsLeavePresenceToTheDispatcher(t *testing.T) {
	modes := make(chan presenceDispatch, 4)
	_, link := presenceServer(t, session.PresenceScope{}, "77777777-7777-7777-7777-777777777777", modes)
	frame := responseFrame(1, "payload")
	frame[0].Clear()
	common.Must((FrameMetadata{SessionID: 1, SessionStatus: SessionStatusNew, Target: net.TCPDestination(net.DomainAddress("example.com"), 443), Option: OptionData}).WriteTo(frame[0]))
	common.Must2(frame[0].Write([]byte{0, 7}))
	common.Must(link.Writer.WriteMultiBuffer(frame))
	if mode := receiveMode(t, modes); mode != session.PresenceModeContext {
		t.Fatalf("an untracked session was dispatched with presence mode %d, want Context", mode)
	}
}

// Ported from the fork's common/mux TestXUDPRuntimeThousandRebindsEndAtZero,
// a structural presence release gate (testing/release/structural_presence.sh).
// A flow that its client moves between two connections a thousand times
// counts its user online at exactly the IP of its current binding after each
// move, is dispatched once, and counts no one once both connections end.
func TestXUDPThousandRebindsEndAtZero(t *testing.T) {
	const (
		id    = "88888888-8888-8888-8888-888888888888"
		email = "rebinds@example.com"
	)
	fixture := presencefixture.New(t)
	modes := make(chan presenceDispatch, 1002)
	globalID := newGlobalID()
	ips := [2]string{"192.0.2.10", "198.51.100.20"}
	var workers [2]*ServerWorker
	var links [2]*buf.Link
	workers[0], links[0] = presenceServer(t, fixture.Scope(t, email, ips[0]), id, modes)
	workers[1], links[1] = presenceServer(t, fixture.Scope(t, email, ips[1]), id, modes)

	for index := range 1001 {
		side := index % 2
		sessionID := uint16(index/2 + 1)
		common.Must(links[side].Writer.WriteMultiBuffer(xudpOpening(sessionID, globalID, xudpTarget, "p")))
		// A client rebinds once the flow has opened on this connection: a
		// rebind that finds the binding still starting is refused.
		waitXUDPBindings(t, globalID, fmt.Sprintf("rebind %d", index), openOn(workers[side], sessionID))
		fixture.AssertIPs(t, email, ips[side])
	}
	if len(modes) != 1 {
		t.Fatalf("the flow was dispatched %d times over 1000 rebinds, want once", len(modes))
	}

	common.Close(links[0].Writer)
	common.Close(links[1].Writer)
	fixture.WaitIPs(t, email)
	sweepXUDP(time.Now().Add(2 * time.Minute))
	fixture.AssertIPs(t, email)
}

// Ported from the fork's common/mux TestXUDPRuntimeAllowsOnlyOneConcurrentRebind.
// Connections that rebind one flow at the same time leave it with one
// binding: the flow is dispatched once and counts its user at one IP, and at
// none once the connections end.
func TestForkXUDPConcurrentRebindsLeaveOneBinding(t *testing.T) {
	const (
		id    = "99999999-9999-9999-9999-999999999999"
		email = "concurrent@example.com"
	)
	fixture := presencefixture.New(t)
	modes := make(chan presenceDispatch, 16)
	globalID := newGlobalID()
	links := make([]*buf.Link, 8)
	for i := range links {
		_, links[i] = presenceServer(t, fixture.Scope(t, email, fmt.Sprintf("192.0.2.%d", 10+i)), id, modes)
	}
	start := make(chan struct{})
	var wrote sync.WaitGroup
	for _, link := range links {
		wrote.Add(1)
		go func() {
			defer wrote.Done()
			<-start
			common.Must(link.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "p")))
		}()
	}
	close(start)
	wrote.Wait()
	receiveMode(t, modes)

	online := fixture.Manager().GetOnlineMap("user>>>" + email + ">>>online")
	deadline := time.Now().Add(time.Second)
	for online.Count() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	fixture.AssertIPCount(t, email, 1)
	select {
	case <-modes:
		t.Fatal("the flow was dispatched again by a concurrent rebind")
	case <-time.After(100 * time.Millisecond):
	}

	for _, link := range links {
		common.Close(link.Writer)
	}
	fixture.WaitIPs(t, email)
	sweepXUDP(time.Now().Add(2 * time.Minute))
	fixture.AssertIPs(t, email)
}
