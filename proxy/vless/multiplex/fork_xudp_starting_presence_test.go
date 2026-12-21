package multiplex

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	presencefixture "github.com/xtls/xray-core/testing/presence"
)

// An XUDP rebind publishes its carrier's presence only once its binding is
// open. Publishing it while the binding still starts showed the user on a
// carrier that had not taken the flow yet, and a client that rebinds again
// as soon as it sees that dropped the next rebind as a conflict
// (docs/FORK.md, TestXUDPThousandRebindsEndAtZero under -race).
func TestXUDPRebindPublishesPresenceOnlyOnceOpen(t *testing.T) {
	const (
		id    = "12121212-1212-1212-1212-121212121212"
		email = "starting@example.com"
	)
	fixture := presencefixture.New(t)
	globalID := newGlobalID()
	// Cleanups run in reverse: the workers close and finish, the backend's
	// gate opens, and a sweep past the minute a closed session leaves its
	// flow for ends the flow; the backend's read then returns.
	backendDone := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-backendDone:
		case <-time.After(5 * time.Second):
			t.Error("the backend still read its flow after the cleanup")
		}
	})
	t.Cleanup(func() { sweepXUDP(time.Now().Add(2 * time.Minute)) })

	dispatched := make(chan struct{}, 1)
	releaseReader := make(chan struct{})
	released := false
	t.Cleanup(func() {
		if !released {
			close(releaseReader)
		}
	})
	newWorker := func(ip string) (*ServerWorker, *buf.Link) {
		serverUplink, serverDownlink := forkLinkPair()
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{User: vlessUser("alice", id)})
		// A one-byte request fills the flow, so a rebind's accept waits for
		// the backend to read.
		ctx = policy.ContextWithBufferPolicy(ctx, policy.Buffer{PerConnection: 0})
		w := NewServerWorkerWithPresence(ctx, func(ctx context.Context, dest net.Destination, link *buf.Link) error {
			defer close(backendDone) // one flow, dispatched once
			dispatched <- struct{}{}
			<-releaseReader
			for {
				mb, err := link.Reader.ReadMultiBuffer()
				buf.ReleaseMulti(mb)
				if err != nil {
					return nil
				}
			}
		}, serverUplink, fixture.Scope(t, email, ip))
		t.Cleanup(func() {
			common.Close(serverDownlink.Writer)
			w.Close()
			select {
			case <-w.WaitClosed():
			case <-time.After(5 * time.Second):
				t.Error("a worker did not finish")
			}
		})
		return w, serverDownlink
	}
	first, firstLink := newWorker("192.0.2.10")
	second, secondLink := newWorker("198.51.100.20")

	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "a")))
	select {
	case <-dispatched:
	case <-time.After(5 * time.Second):
		t.Fatal("the XUDP flow was not dispatched")
	}
	fixture.WaitIPs(t, email, "192.0.2.10")

	common.Must(secondLink.Writer.WriteMultiBuffer(xudpOpening(1, globalID, xudpTarget, "b")))
	waitXUDPBindings(t, globalID, "the rebind to the second carrier", xudpBinding{carrier: second.carrier, session: 1, phase: outputStarting})
	fixture.AssertIPs(t, email, "192.0.2.10")

	released = true
	close(releaseReader)
	waitXUDPBindings(t, globalID, "the rebind to the second carrier", openOn(second, 1))
	fixture.WaitIPs(t, email, "198.51.100.20")

	common.Must(firstLink.Writer.WriteMultiBuffer(xudpOpening(2, globalID, xudpTarget, "c")))
	waitXUDPBindings(t, globalID, "the rebind back to the first carrier", openOn(first, 2))
	fixture.WaitIPs(t, email, "192.0.2.10")
}
