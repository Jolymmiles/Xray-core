package core

import (
	"context"
	"io"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol/udp"
)

// A context canceled before DialUDP returns runs the close callback while
// the connection is still being built. Run with -race: the callback used to
// call the stop function that its own registration was assigning.
func TestUDPPacketConnClosesOnAnAlreadyCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 100 {
		conn := newUDPPacketConn(ctx, nil).(*udpPacketConn)
		<-conn.done.Wait()
		if err := conn.Close(); err != nil {
			t.Fatalf("Close after the context closed the connection: %v", err)
		}
	}
}

// A reply the dispatcher read before Close reaches the callback after Close
// drained the cache. It must be released, not left in the closed cache.
func TestUDPPacketConnReleasesRepliesArrivingAfterClose(t *testing.T) {
	conn := newUDPPacketConn(t.Context(), nil).(*udpPacketConn)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	for range 64 {
		// Release clears a NewWithSize buffer, whose header is its own and
		// not pooled storage, so the test can see it.
		payload := buf.NewWithSize(64)
		conn.callback(t.Context(), &udp.Packet{Payload: payload})
		if payload.Cap() != 0 {
			t.Fatal("a reply arriving after Close was dropped without being released")
		}
	}
	if n := len(conn.cache); n != 0 {
		t.Fatalf("the closed connection kept %d pooled replies", n)
	}
	if _, _, err := conn.ReadFrom(make([]byte, 64)); err != io.EOF {
		t.Fatalf("ReadFrom after Close = %v, want io.EOF", err)
	}
}

// Replies reach the callback while Close runs. Close drains each reply the
// cache admitted before it marked the connection done, and the callback
// releases each later one: none stays in the closed cache. Without cacheMu a
// callback that checked done just before Close admitted its reply after the
// final drain. That window is a few instructions wide, so the test closes many
// connections while four senders deliver replies; it needs two or more CPUs.
func TestUDPPacketConnAdmitsNoReplyAfterTheFinalDrain(t *testing.T) {
	const connections, senders, replies = 20000, 4, 16
	leaked := 0
	for range connections {
		conn := newUDPPacketConn(t.Context(), nil).(*udpPacketConn)
		payloads := make([][]*buf.Buffer, senders)
		for i := range payloads {
			payloads[i] = make([]*buf.Buffer, replies)
			for j := range payloads[i] {
				payloads[i][j] = buf.NewWithSize(8)
			}
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, sent := range payloads {
			wg.Go(func() {
				<-start
				for _, payload := range sent {
					conn.callback(t.Context(), &udp.Packet{Payload: payload})
				}
			})
		}
		wg.Go(func() {
			<-start
			_ = conn.Close()
		})
		close(start)
		wg.Wait()
		if len(conn.cache) != 0 {
			leaked++
			continue
		}
		for _, sent := range payloads {
			for _, payload := range sent {
				if payload.Cap() != 0 {
					t.Fatal("a reply that met Close was neither released nor left for ReadFrom")
				}
			}
		}
	}
	if leaked != 0 {
		t.Fatalf("%d of %d closed connections kept a reply admitted after the final drain", leaked, connections)
	}
}
