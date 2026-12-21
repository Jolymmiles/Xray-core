package core

import (
	"context"
	"io"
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
