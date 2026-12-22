package splithttp

import (
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// A client whose readers return credit as they read (x/net, every 4 KiB
// read) holds unread what it holds: once a download's reader returned
// credit so a few times in a row, the client holds three budgets at most,
// readers keep the whole budget while those that stopped hold up to two,
// and nothing more is given to those that stopped until they read.

// readInSteps has id's reader return steps credits of 4 KiB in a row.
func readInSteps(h *flowHarness, id uint32, steps int) {
	for i := 0; i < steps; i++ {
		creditOn(h, id, 4<<10)
	}
}

// readAtOnce has id's reader read n of what it was sent before it returns any
// of it: the server sends on until the download holds that.
func readAtOnce(t *testing.T, h *flowHarness, id uint32, n int64) {
	t.Helper()
	sendAll(t, h)
	h.locked(func(c *flowConn) {
		s := c.streams[id]
		if more := n - (s.downSent - s.down.returned); more > 0 {
			c.forwardDown(s, more)
			h.toServer.streams[id] += more
		}
	})
	sendAll(t, h)
	creditOn(h, id, n)
}

func TestFlowSmallStepReadersMakeTheClientSmallStep(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 1)
	h.manualGuard()
	sendAll(t, h)
	readInSteps(h, 1, flowStepRun-1)
	h.locked(func(c *flowConn) {
		if c.smallStep {
			t.Fatal("small step before a run of them")
		}
	})
	readInSteps(h, 1, 1)
	h.locked(func(c *flowConn) {
		if !c.smallStep {
			t.Fatal("not small step after a run of small credits")
		}
		if got, want := c.clientLimit(), 3*c.sendWindow; got != want {
			t.Fatalf("limit %d, want %d", got, want)
		}
	})
	// A few frames read at once, as a reader that credits as it reads returns
	// now and then: still small step.
	readAtOnce(t, h, 1, 100<<10)
	h.locked(func(c *flowConn) {
		if !c.smallStep || c.bulkStep {
			t.Fatalf("small %v bulk %v after a few frames at once", c.smallStep, c.bulkStep)
		}
	})
	// One credit of a window's half, as Chromium returns: never again.
	readAtOnce(t, h, 1, 2<<20)
	sendAll(t, h)
	readInSteps(h, 1, 2*flowStepRun)
	h.locked(func(c *flowConn) {
		if c.smallStep || !c.bulkStep {
			t.Fatalf("small %v bulk %v after a bulk credit", c.smallStep, c.bulkStep)
		}
	})
}

// A few frames read at once are no small credit: a run they come into the
// middle of starts over. They used to leave its count as it was, and the next
// small credit went on with it.
func TestFlowFewFramesAtOnceBreakAnUnmadeRun(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 1)
	h.manualGuard()
	sendAll(t, h)
	readInSteps(h, 1, flowStepRun-1)
	readAtOnce(t, h, 1, 100<<10)
	small := func() (small bool) {
		h.locked(func(c *flowConn) { small = c.smallStep })
		return
	}
	sendAll(t, h)
	readInSteps(h, 1, flowStepRun-1)
	if small() {
		t.Fatal("small step without a run of small credits in a row")
	}
	readInSteps(h, 1, 1)
	if !small() {
		t.Fatal("not small step after a run")
	}
}

// Chromium's timer returns small credit at a read flowCreditTimer apart:
// not a run.
func TestFlowTimerCreditIsNotSmallStep(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 6<<20, 1)
	h.manualGuard()
	sendAll(t, h)
	for i := 0; i < 3*flowStepRun; i++ {
		h.locked(func(c *flowConn) {
			if at := c.streams[1].down.creditedAt; !at.IsZero() {
				c.streams[1].down.creditedAt = at.Add(-flowCreditTimer)
			}
		})
		creditOn(h, 1, 16<<10)
	}
	h.locked(func(c *flowConn) {
		if c.smallStep {
			t.Fatal("timer credit read as small steps")
		}
	})
}

// Readers that read a little in small steps and stop in turn, each on a
// Go client's 4 MiB window: they hold no more than three budgets, guard
// rounds give them no more than a frame now and then, and a new reader
// still gets the budget.
func TestFlowSmallStepStoppedReadersHoldThreeBudgets(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 0)
	h.manualGuard()
	setCap := func(id uint32) { h.locked(func(c *flowConn) { c.streams[id].down.cap = 4 << 20 }) }
	round := 1
	const waves = 7
	for wave := 0; wave < waves; wave++ {
		id := uint32(2*wave + 1)
		h.fromClient(func(fr *http2.Framer) {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
		})
		setCap(id)
		sendAll(t, h)
		readInSteps(h, id, flowStepRun)
		setCap(id)
		sendAll(t, h)
		h.locked(func(c *flowConn) {
			floors := int64(wave+1) * h2InitWindow
			if c.totalHolds() > 3*c.sendWindow+floors {
				t.Fatalf("wave %d: %d held, at most %d", wave, c.totalHolds(), 3*c.sendWindow)
			}
		})
		for i := 0; i < 4; i++ {
			guardRoundAt(t, h, round)
			round++
			sendAll(t, h)
		}
	}
	var before int64
	h.locked(func(c *flowConn) {
		if !c.smallStep {
			t.Fatal("not small step")
		}
		before = c.totalHolds()
	})
	// Many rounds of silence: no raises, a frame now and then for a read.
	var given int64
	for i := 0; i < 40; i++ {
		guardRoundAt(t, h, round)
		round++
		sendAll(t, h)
		h.locked(func(c *flowConn) { given = max(given, (c.totalHolds()-before)/h2MinMaxFrameSize) })
	}
	// Rounds 2, 4, 8, 16 and 32 of each one's silence, and its timer's.
	if most := int64(waves * 6); given > most {
		t.Fatalf("%d frames to stopped readers, at most %d", given, most)
	}
	// A reader that goes on reading gets data still, in small steps.
	const id = 2*waves + 1
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
	})
	var got int64
	for i := 0; i < 64; i++ {
		n := h.toServer.streams[id]
		sendOn(t, h, id, n)
		got += n
		creditOn(h, id, max(n, 4<<10))
	}
	if got < 1<<20 {
		t.Fatalf("a new reader got only %d past stopped ones", got)
	}
	// One that stopped reads again: its credit brings it back.
	creditOn(h, 1, 4<<10)
	h.locked(func(c *flowConn) {
		if s := c.streams[1]; s.down.parked || s.down.stopped {
			t.Fatalf("parked %v stopped %v after its credit", s.down.parked, s.down.stopped)
		}
	})
}

// Readers that stopped holding half a budget each, on a small-step client,
// next to one that goes on reading: the reader gets the whole budget a
// round trip while those that stopped hold up to two budgets, less from two
// to three, and a frame at three; the client never holds much more than
// three budgets. Each round trip the reader reads all it was sent and
// returns it in small steps.
func TestFlowSmallStepReaderPaceByWhatStoppedOnesHold(t *testing.T) {
	const budget = flowServerSendWindow
	for _, stopped := range []int{2, 4, 5, 6, 8} {
		h := openStreams(t, budget, 4<<20, 0)
		h.manualGuard()
		round := 1
		open := func(id uint32) {
			h.fromClient(func(fr *http2.Framer) {
				fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
			})
		}
		for i := 0; i < stopped; i++ {
			id := uint32(2*i + 1)
			open(id)
			// It reads in small steps until it holds half a budget, then
			// stops.
			for j := 0; j < 64; j++ {
				h.locked(func(c *flowConn) { c.streams[id].down.cap = budget / 2 })
				sendAll(t, h)
				creditOn(h, id, 4<<10)
			}
			for j := 0; j < 3; j++ {
				guardRoundAt(t, h, round)
				round++
				sendAll(t, h)
			}
		}
		var parked int64
		h.locked(func(c *flowConn) { parked = c.parkedHolds() })
		id := uint32(2*stopped + 1)
		open(id)
		var last int64
		for j := 0; j < 32; j++ {
			n := h.toServer.streams[id]
			sendOn(t, h, id, n)
			last = n
			for n > 0 {
				step := min(n, 16<<10)
				creditOn(h, id, step)
				n -= step
			}
			h.locked(func(c *flowConn) { c.streams[id].down.cap = 4 << 20 })
		}
		var total int64
		h.locked(func(c *flowConn) { total = c.totalHolds() })
		t.Logf("stopped ones hold %.2f budgets: a round trip gives the reader %d KiB, %.2f budgets held",
			float64(parked)/budget, last>>10, float64(total)/budget)
		switch room := 3*budget - parked; {
		case room >= budget && last < budget-h2InitWindow:
			t.Errorf("%d KiB of the room's %d KiB a round trip", last>>10, budget>>10)
		case room < budget && last+h2InitWindow < max(room-h2InitWindow, 0):
			t.Errorf("%d KiB of the room's %d KiB a round trip", last>>10, room>>10)
		}
		if total > 3*budget+int64(stopped+1)*h2InitWindow {
			t.Errorf("%d stopped: %.2f budgets held", stopped, float64(total)/budget)
		}
	}
}

// A download stopped as a reader that credits as it reads goes back to the
// guard once another download on the connection returns credit at once, as
// a browser does: the client is not one that credits as it reads after
// all, and a stop without raises would hold its reader for good.
func TestFlowBulkCreditBringsBackDownloadsStoppedInSmallSteps(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 6<<20, 1)
	h.manualGuard()
	creditOn(h, 0, 15<<20-h2InitWindow)
	sendAll(t, h)
	readInSteps(h, 1, flowStepRun)
	sendAll(t, h)
	for round := 1; round <= 3; round++ {
		guardRoundAt(t, h, round)
		sendAll(t, h)
	}
	h.locked(func(c *flowConn) {
		if s := c.streams[1]; !c.smallStep || !s.down.parked || !s.down.stopped {
			t.Fatalf("small %v parked %v stopped %v", c.smallStep, s.down.parked, s.down.stopped)
		}
	})
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: []byte{0x82}, EndHeaders: true})
	})
	readAtOnce(t, h, 3, 2<<20)
	h.locked(func(c *flowConn) {
		if !c.bulkStep || c.smallStep {
			t.Fatalf("small %v bulk %v after a bulk credit", c.smallStep, c.bulkStep)
		}
		s := c.streams[1]
		if s.down.stopped {
			t.Fatal("still stopped after a bulk credit")
		}
		if s.down.waiting.IsZero() {
			t.Fatal("not back to the guard")
		}
	})
	// And the guard raises it to where a reader credits that does so at half
	// its window, not to what it held at the small credits.
	guardRoundAt(t, h, 4)
	sendAll(t, h)
	h.locked(func(c *flowConn) {
		if s := c.streams[1]; s.downSent-s.down.returned < 3<<20 {
			t.Fatalf("%d unread after a round, short of 3 MiB", s.downSent-s.down.returned)
		}
	})
}

// The same for a download that had made such a run and was not stopped yet as
// the bulk credit came: what it held at those credits is no longer where its
// reader credits, or the next round stops it there.
func TestFlowBulkCreditClearsRunsOfDownloadsNotStopped(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 6<<20, 2)
	h.manualGuard()
	creditOn(h, 0, 15<<20-h2InitWindow)
	sendAll(t, h)
	readInSteps(h, 1, flowStepRun)
	sendAll(t, h)
	guardRoundAt(t, h, 0) // its silence is counted from here
	readAtOnce(t, h, 3, 3<<20)
	h.locked(func(c *flowConn) {
		// The budget is another's: the download gets nothing within it.
		c.downEndedUnread += c.sendWindow
		if s := c.streams[1]; s.down.stopped || s.down.quiet == 0 && s.down.steps != 0 {
			t.Fatalf("fixture: stopped %v, quiet %d, steps %d", s.down.stopped, s.down.quiet, s.down.steps)
		}
	})
	for round := 1; round <= 4; round++ {
		guardRoundAt(t, h, round)
		sendAll(t, h)
	}
	h.locked(func(c *flowConn) {
		if s := c.streams[1]; s.downSent-s.down.returned < 3<<20 {
			t.Fatalf("%d unread, short of 3 MiB: level %d, stopped %v", s.downSent-s.down.returned, s.down.creditLevel, s.down.stopped)
		}
	})
}

// A download stopped as one that credits as it reads, whose run of small
// credits may have been Chromium's timer credits delivered together, still
// gets a frame now and then: Chromium's timer returns credit only at a
// read, and a read needs data.
func TestFlowADownloadStoppedInSmallStepsGetsAFrameToRead(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 6<<20, 1)
	h.manualGuard()
	sendAll(t, h)
	h.fromClient(func(fr *http2.Framer) {
		for range flowStepRun {
			fr.WriteWindowUpdate(1, 16<<10)
		}
	})
	sendAll(t, h)
	// Round 1 starts counting its silence, within the budget.
	guardRoundAt(t, h, 1)
	sendAll(t, h)
	var given []int64
	for round := 2; round <= 12; round++ {
		var before, after int64
		h.locked(func(c *flowConn) { before = c.streams[1].downForwarded })
		guardRoundAt(t, h, round)
		sendAll(t, h)
		h.locked(func(c *flowConn) { after = c.streams[1].downForwarded })
		given = append(given, after-before)
	}
	gave := 0
	for _, g := range given {
		if g > h2MinMaxFrameSize {
			t.Fatalf("given %v", given)
		}
		if g > 0 {
			gave++
		}
	}
	h.locked(func(c *flowConn) {
		if s := c.streams[1]; !c.smallStep || !s.down.parked || !s.down.stopped {
			t.Fatalf("small %v parked %v stopped %v", c.smallStep, s.down.parked, s.down.stopped)
		}
	})
	if gave < 3 {
		t.Fatalf("given %v", given)
	}
	// The read that frame brings returns credit: it is back.
	creditOn(h, 1, 16<<10)
	h.locked(func(c *flowConn) {
		if s := c.streams[1]; s.down.parked || s.down.stopped {
			t.Fatalf("parked %v stopped %v after its credit", s.down.parked, s.down.stopped)
		}
	})
}

// A download whose own credits were Chromium's timer ones
// delivered together, which a guard round finds below the level it held at
// that credit, still gets the frame its timer needs for a read.
//
// Without a limit too, as with one lifted: such a download gets no raise, so
// the frames are all that brings it on.
func TestFlowADownloadThatReturnedBatchedTimerCreditCanFinish(t *testing.T) {
	eachSendWindow(t, batchedTimerCreditFinishes)
}

func batchedTimerCreditFinishes(t *testing.T, sendWindow int64) {
	const (
		id     = 1
		stream = 6 << 20
		conn   = 15 << 20
		chunk  = 16 << 10
		want   = 512 << 10
	)
	h := newFlowHarnessWindow(t, sendWindow)
	h.track()
	h.manualGuard()
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: stream})
		fr.WriteWindowUpdate(0, conn-h2InitWindow)
	})
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: stream})
	}), 0)
	openResponse(t, h, id)
	send := func(id uint32, n int64) {
		t.Helper()
		var cw int64
		h.locked(func(c *flowConn) { cw = c.downConnWindow })
		if n > h.toServer.streams[id] || n > cw {
			t.Fatalf("%d past the windows", n)
		}
		sendOn(t, h, id, n)
	}
	got := int64(4 * chunk)
	send(id, got)
	h.fromClient(func(fr *http2.Framer) {
		for range 4 {
			fr.WriteWindowUpdate(id, chunk)
		}
	})
	// A paused reader runs out of window and starts a guard round while the
	// first download still has data in flight.
	const paused = 3
	openResponse(t, h, paused)
	send(paused, h.toServer.streams[paused])
	h.locked(func(c *flowConn) {
		s := c.streams[paused]
		if s.down.waiting.IsZero() {
			t.Fatal("the paused reader does not wait")
		}
		s.down.waiting = time.Now().Add(-c.guardDelay() - time.Millisecond)
	})
	h.c.fireGuard()
	h.sync()
	receiveAndAck(t, h, h.conn.take(), 0)
	// Read the rest of the sender's window before Chromium's next timer
	// credit is due: the application has read all it got.
	n := h.toServer.streams[id]
	if got+n >= want {
		t.Fatalf("fixture: %d sent", got+n)
	}
	send(id, n)
	got += n
	returned := int64(4 * chunk)
	for round := 1; round <= 64; round++ {
		guardRoundAt(t, h, round)
		n := min(h.toServer.streams[id], want-got)
		if n <= 0 {
			continue
		}
		send(id, n)
		got += n
		if got == want {
			break
		}
		// Once the timer is due, Chromium returns what it read at its next
		// read; with no DATA it has no next read.
		creditOn(h, id, got-returned)
		returned = got
	}
	if got != want {
		h.locked(func(c *flowConn) {
			s := c.streams[id]
			t.Fatalf("got %d of %d: returned %d, held %d, credit level %d, steps %d, parked %v, stopped %v, waiting %v",
				got, want, returned, heldOf(c, id), s.down.creditLevel, s.down.steps, s.down.parked, s.down.stopped, s.down.waiting)
		})
	}
}

// Without a limit there is always room for the frame a stopped download gets
// to read, whatever the others hold: room is what the limit leaves.
func TestFlowNoLimitLeavesRoomForAStoppedDownload(t *testing.T) {
	const others = 8
	h := openStreams(t, 0, 4<<20, others+1)
	h.manualGuard()
	creditOn(h, 0, 1<<30-h2InitWindow)
	const id = 2*others + 1
	for other := uint32(1); other < id; other += 2 {
		h.locked(func(c *flowConn) {
			s := c.streams[other]
			more := c.downOwed(s)
			c.forwardDown(s, more)
			h.toServer.streams[other] += more
		})
	}
	sendAll(t, h)
	readInSteps(h, id, flowStepRun)
	sendAll(t, h)
	before := h.forwarded()
	for round := 1; round <= 4; round++ {
		guardRoundAt(t, h, round)
		sendAll(t, h)
	}
	if h.forwarded() == before {
		t.Fatal("a stopped download gets nothing on a connection without a limit")
	}
}

// A download idle with window left gets no such frame, with a limit or
// without: the server has room for all it wants to send.
func TestFlowIdleReaderInStepsGetsNoTrickle(t *testing.T) {
	eachSendWindow(t, func(t *testing.T, sendWindow int64) {
		h := openStreams(t, sendWindow, 4<<20, 1)
		h.manualGuard()
		sendOn(t, h, 1, 64<<10)
		readInSteps(h, 1, 16)
		before := h.forwarded()
		for round := 1; round <= 10; round++ {
			guardRoundAt(t, h, round)
		}
		if after := h.forwarded(); after != before {
			t.Fatalf("an idle download was given %d more", after-before)
		}
	})
}

// A small-step client's limit is three budgets, or the budget and one
// stream window of the client's up to Chromium's 6 MiB, where that is
// more: room for one reader that credits at half its window, and no more
// for a client that asks for a larger window.
func TestFlowSmallStepLimitKeepsRoomForABrowserWindowOnly(t *testing.T) {
	for _, tc := range []struct {
		budget int64
		window uint32
		limit  int64
	}{
		{flowServerSendWindow, 4 << 20, 3 * flowServerSendWindow},
		{flowServerSendWindow, 16 << 20, 3 * flowServerSendWindow},
		{2 << 20, 4 << 20, 6 << 20},
		{512 << 10, 6 << 20, 512<<10 + 6<<20},
		{512 << 10, 16 << 20, 512<<10 + 6<<20},
	} {
		h := openStreams(t, tc.budget, tc.window, 1)
		h.manualGuard()
		sendAll(t, h)
		readInSteps(h, 1, flowStepRun)
		h.locked(func(c *flowConn) {
			if !c.smallStep {
				t.Fatalf("budget %d, window %d: not small step", tc.budget, tc.window)
			}
			if got := c.clientLimit(); got != tc.limit {
				t.Fatalf("budget %d, window %d: limit %d, want %d", tc.budget, tc.window, got, tc.limit)
			}
		})
	}
}
