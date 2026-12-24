// SPDX-License-Identifier: MPL-2.0

package mplsmux

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// firstDataServer returns a server session that accepts a stream on its
// first data frame, and a raw client peer of it.
func firstDataServer(t *testing.T, maxPending int, timeout time.Duration, logicalHalfClose bool) (*Session, *rawPeer) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	config := DefaultConfig()
	config.KeepAliveDisabled = true
	config.LogicalHalfClose = logicalHalfClose
	config.AcceptOnFirstData = true
	config.MaxPendingOpens = maxPending
	config.PendingOpenTimeout = timeout
	session, err := Server(serverConn, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = session.Close()
		_ = clientConn.Close()
	})
	return session, newRawPeer(t, clientConn)
}

// requireNoAccept checks that no stream is accepted within a short wait.
func requireNoAccept(t *testing.T, session *Session, what string) {
	t.Helper()
	if err := session.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	stream, err := session.AcceptStream()
	if err == nil {
		t.Fatalf("%s: stream %d was accepted", what, stream.ID())
	}
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("%s: AcceptStream: %v, want a timeout", what, err)
	}
	_ = session.SetDeadline(time.Time{})
}

// acceptWithData accepts the next stream and checks its ID and first bytes.
func acceptWithData(t *testing.T, session *Session, streamID uint32, want string) *Stream {
	t.Helper()
	if err := session.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	stream, err := session.AcceptStream()
	if err != nil {
		t.Fatalf("AcceptStream: %v, want stream %d", err, streamID)
	}
	_ = session.SetDeadline(time.Time{})
	if stream.ID() != streamID {
		t.Fatalf("accepted stream %d, want %d", stream.ID(), streamID)
	}
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(want))
	if _, err := io.ReadFull(stream, got); err != nil || string(got) != want {
		t.Fatalf("stream %d read (%q, %v), want %q", streamID, got, err, want)
	}
	if opened := stream.OpenedAt(); opened.IsZero() || time.Since(opened) > 5*time.Second {
		t.Fatalf("stream %d OpenedAt = %v, want the arrival of its open frame", streamID, opened)
	}
	return stream
}

// sync returns once the session has handled every frame written before it:
// the read loop handles frames in order, and a write on net.Pipe returns
// only when the loop has read the keepalive.
func (p *rawPeer) sync() {
	p.t.Helper()
	p.write(frameKeepalive, 0, nil)
}

func pendingState(session *Session) (int, bool) {
	session.streamsMu.Lock()
	defer session.streamsMu.Unlock()
	return len(session.pendingOpens), session.pendingTimer != nil
}

// requireOpensReleased checks that a session with no waiting open holds no
// map for them: a map keeps its buckets when its entries go, so a burst of
// 4096 opens would hold about 320 KiB for the carrier's life.
func requireOpensReleased(t *testing.T, session *Session, what string) {
	t.Helper()
	session.streamsMu.Lock()
	defer session.streamsMu.Unlock()
	if session.pendingOpens != nil {
		t.Fatalf("%s: the session keeps the map of %d waiting opens", what, len(session.pendingOpens))
	}
}

// A stream reaches AcceptStream when its first data frame arrives, with that
// data readable, and not at its open frame: streams are accepted in the
// order of their data.
func TestAcceptOnFirstDataHandsOverAStreamWithItsData(t *testing.T) {
	session, peer := firstDataServer(t, 16, time.Minute, false)
	peer.write(frameOpen, 1, nil)
	peer.write(frameOpen, 3, nil)
	peer.sync()
	requireNoAccept(t, session, "two opens without data")
	if pending, timer := pendingState(session); pending != 2 || !timer {
		t.Fatalf("pending opens %d, timer %v; want 2 and a timer", pending, timer)
	}

	peer.write(frameData, 3, []byte("request three"))
	peer.write(frameData, 1, []byte("request one"))
	acceptWithData(t, session, 3, "request three")
	acceptWithData(t, session, 1, "request one")
	if pending, _ := pendingState(session); pending != 0 {
		t.Fatalf("pending opens %d after both streams were accepted, want 0", pending)
	}
	requireOpensReleased(t, session, "after both streams were accepted")
}

// An open that brings no data within PendingOpenTimeout is refused with a
// close frame and never accepted; the timer stops once nothing waits.
func TestAcceptOnFirstDataRefusesASilentOpenAtItsTimeout(t *testing.T) {
	session, peer := firstDataServer(t, 16, 100*time.Millisecond, false)
	peer.write(frameOpen, 1, nil)
	peer.waitFrame(frameClose, 1)
	peer.write(frameData, 1, []byte("late"))
	requireNoAccept(t, session, "an open refused at its timeout")
	if pending, timer := pendingState(session); pending != 0 || timer {
		t.Fatalf("pending opens %d, timer %v after the refusal; want 0 and no timer", pending, timer)
	}
	requireOpensReleased(t, session, "after the refusal at the timeout")
}

// An open past MaxPendingOpens is refused at once, and the opens before it
// still wait for their data.
func TestAcceptOnFirstDataRefusesAnOpenPastTheLimit(t *testing.T) {
	session, peer := firstDataServer(t, 2, time.Minute, false)
	peer.write(frameOpen, 1, nil)
	peer.write(frameOpen, 3, nil)
	peer.write(frameOpen, 5, nil)
	peer.waitFrame(frameClose, 5)
	peer.write(frameData, 1, []byte("one"))
	acceptWithData(t, session, 1, "one")
	peer.write(frameOpen, 7, nil)
	peer.write(frameData, 7, []byte("seven"))
	acceptWithData(t, session, 7, "seven")
}

// An open that the peer closes, or half-closes, before any data can bring
// no request: it gets a close frame, as the application would answer the
// stream's EOF, and is never accepted.
func TestAcceptOnFirstDataRefusesAnOpenEndedBeforeItsData(t *testing.T) {
	session, peer := firstDataServer(t, 16, time.Minute, true)
	peer.write(frameOpen, 1, nil)
	peer.write(frameClose, 1, nil)
	peer.waitFrame(frameClose, 1)
	peer.write(frameOpen, 3, nil)
	peer.write(frameHalfClose, 3, nil)
	peer.waitFrame(frameClose, 3)
	peer.sync()
	requireNoAccept(t, session, "opens ended before their data")
	if pending, _ := pendingState(session); pending != 0 {
		t.Fatalf("pending opens %d, want 0", pending)
	}
	requireOpensReleased(t, session, "after the opens ended before their data")
}

// A session that ends forgets the opens that wait and stops their timer.
func TestAcceptOnFirstDataForgetsWaitingOpensWithTheSession(t *testing.T) {
	session, peer := firstDataServer(t, 16, time.Minute, false)
	peer.write(frameOpen, 1, nil)
	peer.write(frameOpen, 3, nil)
	peer.sync()
	if pending, timer := pendingState(session); pending != 2 || !timer {
		t.Fatalf("pending opens %d, timer %v; want 2 and a timer", pending, timer)
	}
	_ = session.Close()
	if pending, timer := pendingState(session); pending != 0 || timer {
		t.Fatalf("pending opens %d, timer %v after Close; want 0 and no timer", pending, timer)
	}
}

// The limit fits the close frames the session can queue.
func TestAcceptOnFirstDataConfigIsBounded(t *testing.T) {
	for _, c := range []struct {
		maxPending int
		timeout    time.Duration
	}{{0, time.Second}, {pendingCloseLimit + 1, time.Second}, {16, 0}} {
		config := DefaultConfig()
		config.AcceptOnFirstData = true
		config.MaxPendingOpens = c.maxPending
		config.PendingOpenTimeout = c.timeout
		if err := validateConfig(config); err == nil {
			t.Fatalf("MaxPendingOpens %d, PendingOpenTimeout %v: config accepted", c.maxPending, c.timeout)
		}
	}
}
