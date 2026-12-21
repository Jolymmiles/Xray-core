package http2

import (
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Start a pooled connection with one stream. The peer only drains the
// preface so the test controls the order of reader and writer cleanup.
func activeClientStream(t *testing.T) (*clientStream, net.Conn) {
	t.Helper()
	local, peer := net.Pipe()
	t.Cleanup(func() {
		_ = peer.Close()
		_ = local.Close()
	})
	if err := local.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, peer)
	tr := &Transport{IdleConnTimeout: 5 * time.Minute}
	cc, err := tr.NewClientConn(local)
	if err != nil {
		t.Fatal(err)
	}
	// roundTripViaPool marks the connection used before handing it out.
	atomic.StoreUint32(&cc.atomicReused, 1)
	cs := &clientStream{cc: cc, peerClosed: make(chan struct{})}
	close(cs.peerClosed)
	cc.mu.Lock()
	cc.idleTimer.Stop()
	cc.addStreamLocked(cs)
	cc.mu.Unlock()
	return cs, peer
}

func TestLastStreamDoesNotRearmClosedConn(t *testing.T) {
	cs, peer := activeClientStream(t)
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	cc := cs.cc
	select {
	case <-cc.readerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not finish after peer close")
	}
	cc.forgetStreamID(cs.ID)
	if cc.idleTimer.Stop() {
		t.Fatalf("last stream restarted the %v idle timer after reader cleanup", cc.idleTimeout)
	}
}

// The idle callback runs between the pool reserving a connection and
// RoundTrip attempting to open a stream. Neither attempt gets a stream ID.
func TestIdleExpiryDuringReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cs, peer := activeClientStream(t)
		defer peer.Close()
		cc := cs.cc
		cc.forgetStreamID(cs.ID)
		if !cc.ReserveNewRequest() || !cc.ReserveNewRequest() {
			t.Fatal("could not reserve idle connection")
		}
		<-time.After(cc.idleTimeout + time.Second)
		synctest.Wait()
		for remaining := 2; remaining > 0; remaining-- {
			if state := cc.State(); state.Closed || state.StreamsReserved != remaining {
				t.Errorf("want open connection with %d reservations, got %+v", remaining, state)
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cc.RoundTrip(req); err != errClientConnUnusable {
				t.Fatalf("expired connection returned %v, want unusable", err)
			}
		}
		select {
		case <-cc.readerDone:
		case <-time.After(time.Second):
			t.Fatal("expired socket still open after the last reservation failed")
		}
	})
}
