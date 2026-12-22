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
// a Go client, returns them on the connection only; what open ones hold stays
// unread.
func endedBodies(t *testing.T, body int64, readLater, connSmall bool) (received, ended int64, h *flowHarness) {
	h = stockGoClientWith(t, connSmall)
	for range 100 {
		var read int64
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
				read += unread
			}
		}
		if readLater && read > 0 {
			creditOn(h, 0, read)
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

// TestFlowCreditOnAnEndedResponseArmsNoGuard: the client's credit for what it
// read of a response comes after the server ended it, its upload still open,
// while other downloads hold the whole budget. Nothing waits for that credit.
// Held back by the budget it armed the guard for the ended stream, and the
// guard, on a client that had returned nothing in small steps, lifted the
// connection's limit for good.
func TestFlowCreditOnAnEndedResponseArmsNoGuard(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 35)
	h.manualGuard()
	creditOn(h, 0, 1<<30)
	sendOn(t, h, 1, h.toServer.streams[1])
	h.fromServer(func(fr *http2.Framer) { fr.WriteData(1, true, nil) })
	creditOn(h, 1, 64<<10)
	h.locked(func(c *flowConn) {
		if c.anyWaiting() {
			t.Fatal("an ended download waits for credit")
		}
	})
	before := h.forwarded()
	fireAndAck(t, h)
	h.locked(func(c *flowConn) {
		if c.sendWindow != flowServerSendWindow {
			t.Fatalf("the limit is %d, want %d", c.sendWindow, flowServerSendWindow)
		}
	})
	if after := h.forwarded(); after != before {
		t.Fatalf("the guard gave %d with nothing stuck", after-before)
	}
}

// firefoxClient opens a connection with Firefox's windows: 128 KiB in its
// SETTINGS, 12 MiB for the connection, and each stream raised to 12 MiB as it
// opens, before it carries any DATA.
func firefoxClient(t *testing.T) *flowHarness {
	t.Helper()
	h := newFlowHarnessWindow(t, flowServerSendWindow)
	h.track()
	h.manualGuard()
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 128 << 10})
		fr.WriteWindowUpdate(0, firefoxWindow-h2InitWindow)
	})
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
	}), 0)
	return h
}

const firefoxWindow = 12 << 20

func openFirefox(t *testing.T, h *flowHarness, id uint32) {
	t.Helper()
	h.openRequest(id)
	creditOn(h, id, firefoxWindow-128<<10)
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x88}, EndHeaders: true})
	}), 0)
}

// TestFlowRaisedStreamWindowIsNoCredit: a raise before any DATA returns
// nothing. Taken for data read, it had the client hold 12 MiB less than
// nothing for every open stream: no cap and no budget held a Firefox client,
// a body that ended unread did not count, and one read afterwards counted for
// good.
func TestFlowRaisedStreamWindowIsNoCredit(t *testing.T) {
	h := firefoxClient(t)
	openFirefox(t, h, 1)
	for range 2 * flowStepRun {
		creditOn(h, 1, 1<<10)
	}
	h.locked(func(c *flowConn) {
		if c.incremental || c.smallStep || c.bulkStep || !c.streams[1].down.creditedAt.IsZero() {
			t.Fatal("a raise was taken for credit a reader returned")
		}
	})
	if got, want := h.toServer.streams[1], openingWindow(flowServerSendWindow); got != want {
		t.Fatalf("the download opened with %d, want %d as any other", got, want)
	}
	total := func() (n int64) {
		h.locked(func(c *flowConn) { n = c.totalHolds() })
		return
	}
	window := total()
	if window < openingWindow(flowServerSendWindow) {
		t.Fatalf("the client holds %d with a window of %d open", window, openingWindow(flowServerSendWindow))
	}
	// It ends unread: the client holds the body, and no more window.
	body := h.toServer.streams[1]
	sendOn(t, h, 1, body)
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { fr.WriteData(1, true, nil) }), 1)
	if got := total(); got != body {
		t.Fatalf("the client holds %d with %d unread", got, body)
	}
	// Another ends and is read, returned on the connection only.
	openFirefox(t, h, 3)
	sendOn(t, h, 3, 64<<10)
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { fr.WriteData(3, true, nil) }), 3)
	creditOn(h, 0, 64<<10)
	if got := total(); got != body {
		t.Fatalf("the client holds %d once it read the second body, want the first's %d", got, body)
	}
}

// TestFlowRaisedStreamWindowIsTheReadersWindow: the guard raises a Firefox
// download to where a reader on its 12 MiB window returns credit, in one
// round, and the client's window takes all the server may send.
func TestFlowRaisedStreamWindowIsTheReadersWindow(t *testing.T) {
	h := firefoxClient(t)
	openFirefox(t, h, 1)
	sendAll(t, h)
	fireAndAck(t, h)
	if got := h.toServer.streams[1]; got < 4<<20-flowStartWindow {
		t.Fatalf("a round gave %d, short of the 4 MiB after which Firefox returns credit", got)
	}
	var sent int64
	for range 12 {
		sendAll(t, h)
		fireAndAck(t, h)
	}
	h.locked(func(c *flowConn) {
		sent = c.streams[1].downSent
		if owed := c.downOwed(c.streams[1]); owed != firefoxWindow-c.streams[1].downForwarded-int64(c.clientShown) {
			t.Errorf("the client's window still has %d, forwarded %d", owed, c.streams[1].downForwarded)
		}
	})
	if sent > firefoxWindow {
		t.Fatalf("the server sent %d on a window of %d", sent, firefoxWindow)
	}
}

// TestFlowRaiseAfterTheFirstDataIsNoCredit: the server answers before a
// Firefox client's raise arrives. The raise says nothing of its reader. The
// 16 KiB sent by then, taken for data read, made the client one that credits
// in small steps, and the download one whose reader returned credit holding
// 128 KiB: it stopped short of the 4 MiB Firefox reads before it returns any.
func TestFlowRaiseAfterTheFirstDataIsNoCredit(t *testing.T) {
	h := firefoxClient(t)
	ids := []uint32{1, 3}
	for _, id := range ids {
		openResponse(t, h, id)
		sendOn(t, h, id, 16<<10)
		creditOn(h, id, firefoxWindow-128<<10)
	}
	h.locked(func(c *flowConn) {
		if s := c.streams[1]; c.incremental || s.down.creditLevel != 0 || !s.down.creditedAt.IsZero() {
			t.Fatalf("small steps %v, credit level %d, credited %v", c.incremental, s.down.creditLevel, !s.down.creditedAt.IsZero())
		}
	})
	for round := 1; round <= 20; round++ {
		sendAll(t, h)
		guardRoundAt(t, h, round)
	}
	h.locked(func(c *flowConn) {
		for _, id := range ids {
			if sent := c.streams[id].downSent; sent < 4<<20 {
				t.Errorf("stream %d stands at %d, short of 4 MiB", id, sent)
			}
		}
	})
}

// TestFlowReadAndRaiseInOneCredit: a client that widens its window by more
// than it returns, in one WINDOW_UPDATE, as one that tunes its window to the
// path does. All of it is accounted for, so that nothing stays held for good.
func TestFlowReadAndRaiseInOneCredit(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 1<<20, 1)
	h.manualGuard()
	creditOn(h, 0, 1<<30)
	for range 4 {
		sendAll(t, h)
		var unread int64
		h.locked(func(c *flowConn) { unread = c.streams[1].downSent - c.streams[1].down.returned })
		creditOn(h, 1, 3*unread)
		h.locked(func(c *flowConn) {
			if s := c.streams[1]; s.down.returned != s.downSent || c.downHeld(s) != c.downUnsent(s) {
				t.Fatalf("with all read the client holds %d more than its window", c.downHeld(s)-c.downUnsent(s))
			}
		})
	}
}

// TestFlowLoweredWindowCountsTheRaise: a SETTINGS that lowers the initial
// window takes the change off a raised stream and leaves its raise, as in the
// client: nothing is given up while the stream has window for what the server
// was forwarded.
func TestFlowLoweredWindowCountsTheRaise(t *testing.T) {
	h := firefoxClient(t)
	openFirefox(t, h, 1)
	sendAll(t, h)
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 64 << 10})
	})
	if h.readErr != nil || h.c.isBroken() {
		t.Fatalf("the connection was given up: %v", h.readErr)
	}
	h.locked(func(c *flowConn) {
		s := c.streams[1]
		if window := int64(64<<10) + firefoxWindow - 128<<10; c.downHeld(s)+c.downOwed(s) != window {
			t.Fatalf("the stream's window is %d, want %d", c.downHeld(s)+c.downOwed(s), window)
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
