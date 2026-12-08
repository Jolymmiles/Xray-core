package splithttp

import (
	"fmt"
	"testing"

	"golang.org/x/net/http2"
)

// Readers that stop on the windows of a stock Go h2Flow client (4 MiB a
// stream, 1 GiB for the connection): its large connection
// window does not replace the budget, and what the client holds stays within
// the limit (clientLimit) however many readers stop, with what downloads
// that ended left unread, as END_STREAM does not consume the client's
// buffered body.

const stockGoStream = 4 << 20

// stockGoClient opens 21 downloads on a stock Go client's windows; the
// first reads 16 KiB and returns it, as stock Go does.
func stockGoClient(t *testing.T) *flowHarness {
	return stockGoClientWith(t, true)
}

// stockGoClientWith is stockGoClient; with connSmall the client returns the
// first 16 KiB on the connection too, which shows it credits the connection
// in small steps (a Go client); without, it never credits the connection
// (Chromium's, at half a window).
func stockGoClientWith(t *testing.T, connSmall bool) *flowHarness {
	h := newFlowHarnessWindow(t, flowServerSendWindow)
	h.track()
	h.manualGuard()
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: stockGoStream})
		fr.WriteWindowUpdate(0, 1<<30)
	})
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
	}), 0)
	for id := uint32(1); id <= 41; id += 2 {
		openResponse(t, h, id)
	}
	if n := sendAllowed(t, h, 1, 16<<10); n != 16<<10 {
		t.Fatalf("stream 1 sent %d", n)
	}
	if connSmall {
		creditOn(h, 0, 16<<10)
	}
	creditOn(h, 1, 16<<10)
	h.locked(func(c *flowConn) {
		if c.downConnSmall != connSmall {
			t.Fatalf("small connection credit seen %v, want %v", c.downConnSmall, connSmall)
		}
	})
	return h
}

// sendAllowed sends up to limit of what both the stream's and the
// connection's window allow.
func sendAllowed(t *testing.T, h *flowHarness, id uint32, limit int64) int64 {
	t.Helper()
	var conn int64
	h.locked(func(c *flowConn) { conn = c.downConnWindow })
	n := max(min(h.toServer.streams[id], conn, limit), 0)
	if n == 0 {
		return 0
	}
	h.toServer.streams[id] -= n
	if got := receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { writeDataSplit(fr, id, int(n)) }), id); int64(got) != n {
		t.Fatalf("%d of %d bytes reached the client", got, n)
	}
	h.locked(func(c *flowConn) {
		if c.downConnWindow < 0 {
			t.Fatal("the server sent past the connection's window")
		}
	})
	return n
}

// unreadEach is what the client holds unread of each stream still kept.
func unreadEach(h *flowHarness) map[uint32]int64 {
	m := map[uint32]int64{}
	h.locked(func(c *flowConn) {
		for id, s := range c.streams {
			m[id] = s.downSent - s.down.returned
		}
	})
	return m
}

func TestFlowStoppedReadersKeepAnAggregateBound(t *testing.T) {
	h := stockGoClient(t)
	// every reader stops: no stream or connection credit any more
	for range 100 {
		for id := uint32(1); id <= 41; id += 2 {
			sendAllowed(t, h, id, 1<<62)
		}
		fireAndAck(t, h)
	}
	var unread int64
	for id, n := range unreadEach(h) {
		if n > stockGoStream {
			t.Fatalf("stream %d was sent %d past its window", id, n-stockGoStream)
		}
		unread += n
	}
	// The limit, the budget and three reserves of one window of the
	// client's each (16 MiB), and every stream's frame: none of the readers
	// returned credit, so the guard raised them towards where a reader that
	// credits at half its window, or later, would, while the limit had room.
	var limit, floors int64
	h.locked(func(c *flowConn) { limit, floors = c.clientLimit(), int64(len(c.streams))*h2InitWindow })
	if limit != flowServerSendWindow+3*stockGoStream {
		t.Fatalf("the limit is %d", limit)
	}
	bound := limit + floors
	t.Logf("unread %d, bound %d", unread, bound)
	if unread > bound {
		t.Fatalf("the client holds %d unread, past %d", unread, bound)
	}
}

// endedBodies sends 21 responses of body each, all readers stopped after
// the first 16 KiB, and returns what the client got and how many ended.
// With readLater the application reads the ended bodies after all and, as
// a Go client, returns them on the connection only.
func endedBodies(t *testing.T, body int64, readLater, connSmall bool) (received, ended int64, h *flowHarness) {
	h = stockGoClientWith(t, connSmall)
	credited := int64(16 << 10)
	for range 100 {
		for id, unread := range unreadEach(h) {
			received += sendAllowed(t, h, id, body-unread)
			unread = unreadEach(h)[id]
			if unread > stockGoStream {
				t.Fatalf("stream %d holds %d", id, unread)
			}
			if unread == body {
				receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { fr.WriteData(id, true, nil) }), id)
				h.locked(func(c *flowConn) {
					if c.streams[id] != nil {
						t.Fatalf("stream %d stays after it ended", id)
					}
				})
				ended++
			}
		}
		if owed := received + 16<<10 - credited; readLater && owed > 0 {
			creditOn(h, 0, owed)
			credited += owed
		}
		fireAndAck(t, h)
	}
	return
}

func TestFlowEndedBodiesCountAgainstTheLimit(t *testing.T) {
	for _, tc := range []struct {
		body      int64
		connSmall bool
	}{{1 << 20, true}, {3 << 20, true}, {4 << 20, true}, {1 << 20, false}} {
		t.Run(fmt.Sprintf("%d small %v", tc.body, tc.connSmall), func(t *testing.T) {
			received, ended, h := endedBodies(t, tc.body, false, tc.connSmall)
			// The limit (the budget and three reserves) and every stream's
			// frame. A client that does not credit the connection in small
			// steps shows no ended body read on it: what ended downloads
			// left counts all the same.
			var holds, bound int64
			h.locked(func(c *flowConn) { holds, bound = c.clientHolds(), c.clientLimit()+21*h2InitWindow })
			t.Logf("body %d: %d ended, %d unread, clientHolds %d, bound %d", tc.body, ended, received, holds, bound)
			if received > bound {
				t.Fatalf("%d unread past %d", received, bound)
			}
		})
	}
}

// TestFlowEndedBodiesReadFreeTheLimit: the ended bodies are read after all,
// their connection credit frees the limit, and every response gets through
// whose reader never returned credit. The first one's did, and then held
// more than it held then over a guard round without returning any: its
// reader stopped, and it gets no more than the trickle a parked download
// gets.
func TestFlowEndedBodiesReadFreeTheLimit(t *testing.T) {
	_, ended, h := endedBodies(t, 3<<20, true, true)
	if ended != 20 {
		t.Fatalf("%d of 20 responses got through", ended)
	}
	h.locked(func(c *flowConn) {
		if s := c.streams[1].down; !s.parked || !s.stopped {
			t.Fatalf("the first: parked %v, stopped %v", s.parked, s.stopped)
		}
	})
}

// TestFlowCreditAfterAResponseEndedFreesTheLimit: the server ended a parked
// response while the upload is still open, and the client's credit for its
// body comes after that, on the stream and on the connection: the body is
// read, and the limit is free again.
func TestFlowCreditAfterAResponseEndedFreesTheLimit(t *testing.T) {
	h := newFlowHarnessWindow(t, flowServerSendWindow)
	t.Cleanup(func() { h.c.Close() })
	h.openStream(4 << 20)
	h.locked(func(c *flowConn) { c.park(c.streams[1]) })
	h.fromServer(func(fr *http2.Framer) {
		writeDataSplit(fr, 1, 16384)
		fr.WriteData(1, true, nil)
	})
	unread := func() (n int64) {
		h.locked(func(c *flowConn) {
			if c.streams[1] == nil {
				t.Fatal("stream 1 is gone while its upload is open")
			}
			n = c.endedUnread()
		})
		return
	}
	if n := unread(); n != 16384 {
		t.Fatalf("the ended body counts %d, want 16384", n)
	}
	h.fromClient(func(fr *http2.Framer) { fr.WriteWindowUpdate(1, 16384) })
	h.fromClient(func(fr *http2.Framer) { fr.WriteWindowUpdate(0, 16384) })
	if n := unread(); n != 0 {
		t.Fatalf("after its credit the ended body counts %d, want 0", n)
	}
}
