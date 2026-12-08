package splithttp

import (
	"cmp"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// Downloads that return no credit over a whole guard round leave the budget
// (parked) and count only against the limit of what the client may hold;
// their own credit brings them back. Parked ones are raised towards where
// their reader returns credit, the one stuck longest first, within the
// limit; one that holds as much as its reader held when it returned credit
// gets no more than a trickle. The guard comes back while any is parked,
// ever later while nothing moves.

// locked runs f with the governor's state held still.
func (h *flowHarness) locked(f func(c *flowConn)) {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	f(h.c)
}

// manualGuard leaves the guard to the test: its timer fires nothing, while
// the governor still notes when it would (guardArmed, guardAt).
func (h *flowHarness) manualGuard() {
	h.locked(func(c *flowConn) {
		if c.guard != nil {
			c.guard.Stop()
		}
		c.guard = time.AfterFunc(time.Duration(1<<62), func() {})
	})
	h.t.Cleanup(func() { h.c.Close() })
}

// unstickAt runs one guard round at now.
func unstickAt(t *testing.T, h *flowHarness, now time.Time) {
	t.Helper()
	var out []byte
	h.locked(func(c *flowConn) { out = c.unstick(now, nil) })
	h.toServer.receive(t, out)
}

// guardRoundAt is a guard round hours hours on, a guard delay or more after
// the last.
func guardRoundAt(t *testing.T, h *flowHarness, hours int) {
	t.Helper()
	unstickAt(t, h, time.Now().Add(time.Duration(hours)*time.Hour))
}

// fireAndAck runs the guard as the connection does: a guard delay passed
// for every wait, the guard sends its PING and the client answers it.
func fireAndAck(t *testing.T, h *flowHarness) {
	t.Helper()
	h.locked(func(c *flowConn) {
		at := time.Now().Add(-c.guardDelay() - time.Second)
		for _, s := range c.streams {
			if !s.down.waiting.IsZero() {
				s.down.waiting = at
			}
		}
	})
	h.c.fireGuard()
	h.sync()
	receiveAndAck(t, h, h.conn.take(), 0)
}

// openResponse opens a download on id and the server answers its headers.
func openResponse(t *testing.T, h *flowHarness, id uint32) {
	h.openRequest(id)
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x88}, EndHeaders: true})
	}), 0)
}

// sendOn sends n on id, all of which reaches the client, and answers the
// PINGs that come with it.
func sendOn(t *testing.T, h *flowHarness, id uint32, n int64) {
	t.Helper()
	if n <= 0 {
		return
	}
	h.toServer.streams[id] -= n
	if got := receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { writeDataSplit(fr, id, int(n)) }), id); int64(got) != n {
		t.Fatalf("%d of %d bytes on stream %d reached the client", got, n, id)
	}
}

func creditOn(h *flowHarness, id uint32, n int64) {
	h.fromClient(func(fr *http2.Framer) { fr.WriteWindowUpdate(id, uint32(n)) })
}

// parkedIDs is the downloads parked so far.
func parkedIDs(h *flowHarness) (ids []uint32) {
	h.locked(func(c *flowConn) {
		for id, s := range c.streams {
			if s.down.parked {
				ids = append(ids, id)
			}
		}
	})
	slices.Sort(ids)
	return
}

// sendAll has the server send all the credit it holds on every stream.
func sendAll(t *testing.T, h *flowHarness) {
	for id, n := range h.toServer.streams {
		sendOn(t, h, id, n)
	}
}

func heldOf(c *flowConn, id uint32) int64 {
	s := c.streams[id]
	return int64(c.clientShown) + s.downForwarded - s.down.returned
}

// oneStoppedAtLevel is one download that sent its window, returned 8 KiB
// of it and nothing more.
func oneStoppedAtLevel(t *testing.T) *flowHarness {
	h := openStreams(t, flowServerSendWindow, 4<<20, 1)
	h.manualGuard()
	sendOn(t, h, 1, h.toServer.streams[1])
	creditOn(h, 1, 8<<10)
	return h
}

// The first guard round after the budget is spent starts counting the
// silence; the next one finds every download quiet for a whole round and
// parks it. A new download then gets the budget, which the quiet ones held,
// and a parked one's credit brings it back into the budget.
func TestFlowQuietDownloadsLeaveTheBudgetUntilTheyCredit(t *testing.T) {
	h := stuckAtLimit(t, true)
	if p := parkedIDs(h); len(p) != 0 {
		t.Fatalf("parked %v before a round went by whole", p)
	}
	guardRoundAt(t, h, 2)
	var all []uint32
	for id := uint32(1); id < 40; id += 2 {
		all = append(all, id)
	}
	if p := parkedIDs(h); !slices.Equal(p, all) {
		t.Fatalf("parked %v, want %v", p, all)
	}
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 41, BlockFragment: []byte{0x82}, EndHeaders: true})
	})
	if got := h.toServer.streams[41]; got <= flowShownLimited {
		t.Fatalf("a new download gets %d, want the budget the quiet ones held", got)
	}
	creditOn(h, 3, 64<<10)
	h.locked(func(c *flowConn) {
		if s := c.streams[3].down; s.parked || s.stopped || c.downParked != 19 {
			t.Fatalf("after its credit: parked %v, stopped %v, %d parked", s.parked, s.stopped, c.downParked)
		}
	})
}

// A reader that returned credit holding a megabyte, and then none while it
// holds as much: it stopped, or has what it needs. The guard raises it no
// further; in rounds 2, 4 and 8 of its silence it gets an eighth of that
// more, in case its reader's point lies a little past it, and once as 5 s
// went by since its credit: Chromium returns credit on its timer only at a
// read.
func TestFlowDownloadAtItsCreditLevelGetsOnlyATrickle(t *testing.T) {
	h := oneStoppedAtLevel(t)
	var level int64
	h.locked(func(c *flowConn) { level = c.streams[1].down.creditLevel })
	if level <= 0 {
		t.Fatal("no credit level noted")
	}
	var given []int64
	for round := 1; round <= 10; round++ {
		var before int64
		h.locked(func(c *flowConn) { before = c.streams[1].downForwarded })
		guardRoundAt(t, h, round)
		h.locked(func(c *flowConn) {
			s := c.streams[1]
			given = append(given, s.downForwarded-before)
			if round >= 2 && !(s.down.parked && s.down.stopped) {
				t.Fatalf("round %d: parked %v, stopped %v", round, s.down.parked, s.down.stopped)
			}
		})
	}
	trickle := max(level/8, h2MinMaxFrameSize)
	var rounds []int
	for i, g := range given {
		if g > 0 {
			rounds = append(rounds, i+1)
		}
		if g > trickle {
			t.Fatalf("given %v, past a trickle of %d", given, trickle)
		}
	}
	// Round 1 starts counting; the silence is whole from round 2 on, an
	// hour past the credit: the timer's trickle, then rounds 2, 4 and 8.
	if !slices.Equal(rounds, []int{2, 3, 5, 9}) {
		t.Fatalf("trickles in rounds %v, given %v", rounds, given)
	}
}

// The timer's trickle comes once, as 5 s went by since the reader's credit,
// and not before: a guard round every 0.8 s gives it in round 7, between
// those of rounds 2, 4 and 8 of the silence.
func TestFlowDownloadAtItsCreditLevelGetsTheTimersTrickleOnce(t *testing.T) {
	h := oneStoppedAtLevel(t)
	var credited time.Time
	h.locked(func(c *flowConn) { credited = c.streams[1].down.creditedAt })
	if credited.IsZero() {
		t.Fatal("no credit time noted")
	}
	var rounds []int
	for round := 1; round <= 12; round++ {
		var before, after int64
		h.locked(func(c *flowConn) { before = c.streams[1].downForwarded })
		unstickAt(t, h, credited.Add(time.Duration(round)*800*time.Millisecond))
		h.locked(func(c *flowConn) { after = c.streams[1].downForwarded })
		if after > before {
			rounds = append(rounds, round)
		}
	}
	if !slices.Equal(rounds, []int{3, 5, 7, 9}) {
		t.Fatalf("trickles in rounds %v", rounds)
	}
}

// A reader stopped at its credit level, returned credit once and no more:
// the guard comes back for its trickles, up to round 128 of its silence,
// and then no more, so a stopped app does not cost the connection a PING
// every 5 s.
func TestFlowGuardLeavesAStoppedDownloadAfterItsLastTrickle(t *testing.T) {
	h := oneStoppedAtLevel(t)
	last := -1
	for round := 1; round <= 300; round++ {
		var back bool
		h.locked(func(c *flowConn) { c.guardArmed = false })
		unstickAt(t, h, time.Now().Add(time.Duration(5*round)*time.Second))
		h.locked(func(c *flowConn) { back = c.guardArmed })
		if back {
			last = round
		}
	}
	h.locked(func(c *flowConn) {
		if s := c.streams[1].down; !s.parked || !s.stopped {
			t.Fatalf("parked %v, stopped %v", s.parked, s.stopped)
		}
	})
	if last < 121 || last > 141 {
		t.Fatalf("the guard came back last in round %d", last)
	}
}

// The timer's trickle waits for room: a round where the client's
// connection window has none past a reader's point gives it nothing, and a
// later one does.
func TestFlowTimersTrickleWaitsForRoom(t *testing.T) {
	h := oneStoppedAtLevel(t)
	var credited time.Time
	var high, point int64
	h.locked(func(c *flowConn) {
		credited = c.streams[1].down.creditedAt
		high = c.downConnHigh
		point = int64(c.clientInit)/2 + flowSmallCredit
	})
	var given []int64
	for round := 1; round <= 4; round++ {
		var before, after int64
		h.locked(func(c *flowConn) {
			c.downConnHigh = high
			if round == 2 || round == 3 {
				c.downConnHigh = point
			}
			before = c.streams[1].downForwarded
		})
		unstickAt(t, h, credited.Add(time.Duration(5*round)*time.Second))
		h.locked(func(c *flowConn) { after = c.streams[1].downForwarded })
		given = append(given, after-before)
	}
	if given[1] != 0 || given[2] != 0 {
		t.Fatalf("given %v with no room", given)
	}
	if given[3] <= 0 {
		t.Fatalf("given %v: no timer's trickle once there is room", given)
	}
}

// The guard comes back while a download is parked, even with nothing
// waiting: the silence that may stop it is counted in its rounds. Rounds
// that give nothing come back ever later, up to flowGuardIdleMax.
func TestFlowGuardComesBackForParkedDownloadsEverLater(t *testing.T) {
	h := stuckAtLimit(t, true)
	var waits []time.Duration
	for round := 2; round < 14; round++ {
		sendAll(t, h)
		guardRoundAt(t, h, round)
		h.locked(func(c *flowConn) {
			if !c.guardArmed {
				t.Fatalf("round %d: parked downloads do not bring the guard back", round)
			}
			waits = append(waits, time.Until(c.guardAt))
		})
	}
	last := waits[len(waits)-1]
	if last < 4*time.Second-time.Second/10 || last > flowGuardIdleMax {
		t.Fatalf("the guard's waits %v", waits)
	}
	h.locked(func(c *flowConn) {
		if c.downParked == 0 {
			t.Fatal("nothing parked")
		}
		for _, s := range c.streams {
			s.down.waiting = time.Time{}
		}
		c.guardArmed = false
	})
	guardRoundAt(t, h, 14)
	h.locked(func(c *flowConn) {
		if !c.guardArmed {
			t.Fatal("with nothing waiting parked downloads do not bring the guard back")
		}
		for _, s := range c.streams {
			s.down.waiting = time.Time{}
		}
	})
	h.c.fireGuard()
	h.sync()
	if len(pings(t, h.conn.take())) == 0 {
		t.Fatal("the guard sent no PING for parked downloads")
	}
}

// Raises go in the order downloads got stuck: those raised are the first
// ones to have got stuck.
func TestFlowRaisesGoToTheDownloadsStuckLongest(t *testing.T) {
	h := stuckAtLimit(t, true)
	type stuck struct {
		at time.Time
		id uint32
	}
	var order []stuck
	h.locked(func(c *flowConn) {
		// Stream 1 returned credit and holds what it held then: no raise.
		for id, s := range c.streams {
			if id != 1 && !s.down.stuckSince.IsZero() {
				order = append(order, stuck{s.down.stuckSince, id})
			}
		}
	})
	slices.SortFunc(order, func(a, b stuck) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return cmp.Compare(a.id, b.id)
	})
	guardRoundAt(t, h, 2)
	var raised, first []uint32
	for _, o := range order {
		if h.toServer.streams[o.id] > 8<<10 {
			raised = append(raised, o.id)
		}
	}
	if len(raised) == 0 {
		t.Fatal("nothing raised")
	}
	for _, o := range order[:len(raised)] {
		first = append(first, o.id)
	}
	if !slices.Equal(raised, first) {
		t.Fatalf("raised %v, want the first stuck %v", raised, first)
	}
}

// Readers that each take the budget and stop, one after another: each
// leaves the budget to the next, but what they hold counts against the
// limit, so once they hold all of it the next download gets no more than
// its frame, however many stop.
func TestFlowReadersThatStopInTurnHoldNoMoreThanTheLimit(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 0)
	h.manualGuard()
	var took []int64
	setCap := func(id uint32) { h.locked(func(c *flowConn) { c.streams[id].down.cap = 4 << 20 }) }
	for wave := 0; wave < 7; wave++ {
		id := uint32(2*wave + 1)
		h.fromClient(func(fr *http2.Framer) {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x82}, EndHeaders: true})
		})
		// It reads a little and returns it, as a Go client does, with a cap
		// that lets it take the whole budget; then it stops.
		setCap(id)
		sendAll(t, h)
		creditOn(h, id, 4<<10)
		setCap(id)
		creditOn(h, id, 4<<10)
		sendAll(t, h)
		h.locked(func(c *flowConn) {
			took = append(took, heldOf(c, id))
			floors := int64(wave+1) * h2InitWindow
			if c.totalHolds() > c.clientLimit()+floors {
				t.Fatalf("wave %d: %d held, took %v", wave, c.totalHolds(), took)
			}
		})
		guardRoundAt(t, h, 2*wave+2)
		guardRoundAt(t, h, 2*wave+3)
		// A download that holds no more than its frame stays in the budget.
		h.locked(func(c *flowConn) {
			if pastFrame := took[wave] > int64(c.clientShown); c.streams[id].down.parked != pastFrame {
				t.Fatalf("wave %d: parked %v, took %v", wave, c.streams[id].down.parked, took)
			}
		})
	}
	if took[0] < 3<<20 {
		t.Fatalf("the first did not take the budget: %v", took)
	}
	if took[6] > 2*h2InitWindow {
		t.Fatalf("the last took more than a frame: %v", took)
	}
}

// A parked download whose reader returned credit holding a megabyte, and
// holds less now: the guard raises it to that level, not to half the
// client's window.
func TestFlowARaiseStopsAtTheReadersCreditLevel(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 6<<20, 1)
	h.manualGuard()
	creditOn(h, 1, 4<<10)
	const level = 1 << 20
	var before, after int64
	h.locked(func(c *flowConn) {
		before = heldOf(c, 1)
		s := c.streams[1]
		s.down.creditLevel = level
		c.park(s)
		s.down.quiet = 2
		s.down.waiting = time.Now()
	})
	if before >= level {
		t.Fatalf("fixture: holds %d", before)
	}
	guardRoundAt(t, h, 1)
	h.locked(func(c *flowConn) { after = heldOf(c, 1) })
	if after <= before || after > level+flowSmallCredit {
		t.Fatalf("raised %d -> %d, want up to %d", before, after, level)
	}
}

// Chromium's windows (6 MiB a stream, 15 MiB the connection, which it
// credits only as it reads): downloads whose readers never return credit
// are raised to half a window, but past that leave the client's connection
// window half a stream window: no doubling on fills it, and a reader still
// gets some of it.
func TestFlowRaisesLeaveAConnectionThatCreditsOnReadAReadersPoint(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 6<<20, 4)
	h.manualGuard()
	creditOn(h, 0, 15<<20-h2InitWindow)
	send := func() {
		for id, n := range h.toServer.streams {
			var conn int64
			h.locked(func(c *flowConn) { conn = c.downConnWindow })
			sendOn(t, h, id, min(n, conn))
		}
	}
	send()
	// One reader returns a little, so the budget holds.
	creditOn(h, 1, 4<<10)
	for round := 1; round <= 60; round++ {
		send()
		guardRoundAt(t, h, round)
	}
	send()
	point := int64(3<<20) + flowSmallCredit
	h.locked(func(c *flowConn) {
		var raised []int64
		at := 0
		for id := range c.streams {
			held := heldOf(c, id)
			raised = append(raised, held)
			if held >= point {
				at++
			}
		}
		if at < 2 {
			t.Fatalf("raised to %v", raised)
		}
		if c.downConnWindow < 2<<20 {
			t.Fatalf("%d of the connection window left, raised to %v", c.downConnWindow, raised)
		}
	})
}
