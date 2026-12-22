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
	h.locked(func(c *flowConn) {
		c.guardArmed = false // it went off
		out = c.unstick(now, nil)
	})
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
	h.fireGuardOnce(t)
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

// oneStoppedAtLevel is one download that used its window and whose reader
// returned 8 KiB of it and nothing more; the server has used that too.
func oneStoppedAtLevel(t *testing.T) *flowHarness {
	h := openStreams(t, flowServerSendWindow, 4<<20, 1)
	h.manualGuard()
	sendAll(t, h)
	creditOn(h, 1, 8<<10)
	sendAll(t, h)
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

// A reader that returned credit, and then none while its download holds what
// it held then and more: it stopped, or has what it needs. In the first round
// after its credit nobody knows yet, and it gets what a reader needs that
// credits at half its window. From then on the guard raises it no further; in
// rounds 2, 4 and 8 of its silence it gets an eighth of what it held more, in
// case its reader's point lies a little past it, and once as 5 s went by
// since its credit: Chromium returns credit on its timer only at a read.
func TestFlowDownloadAtItsCreditLevelGetsOnlyATrickle(t *testing.T) {
	h := oneStoppedAtLevel(t)
	var level, first int64
	h.locked(func(c *flowConn) {
		level = c.streams[1].down.creditLevel
		first = c.readerPoint() - heldOf(c, 1)
	})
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
		sendAll(t, h)
	}
	trickle := max(level/8, h2MinMaxFrameSize)
	var rounds []int
	if given[0] != first {
		t.Fatalf("round 1 gave %d, want its reader's point, %d more", given[0], first)
	}
	for i, g := range given[1:] {
		if g > 0 {
			rounds = append(rounds, i+2)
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
		sendAll(t, h)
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
		sendAll(t, h)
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
		sendAll(t, h)
	}
	if given[1] != 0 || given[2] != 0 {
		t.Fatalf("given %v with no room", given)
	}
	if given[3] <= 0 {
		t.Fatalf("given %v: no timer's trickle once there is room", given)
	}
}

// The guard comes back while a parked download is out of window, even with
// nothing waiting: the silence that may stop it is counted in its rounds.
// Rounds that give nothing come back ever later, up to flowGuardIdleMax, and
// send no PING: there is nothing for its ACK to carry.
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
	})
	for range 40 {
		h.locked(func(c *flowConn) { c.guardArmed = false })
		h.fireGuardOnce(t)
		sendAll(t, h)
	}
}

// fireGuardOnce runs the guard's timer and has the client answer. A PING goes
// if and only if there is credit for its ACK to carry.
func (h *flowHarness) fireGuardOnce(t *testing.T) {
	t.Helper()
	before := h.forwarded()
	h.c.fireGuard()
	h.sync()
	h.answerGuard(t, before)
}

// pingsAnswered has the client have answered every PING so far, leaving the
// round trip unknown: over the harness it would be none.
func (h *flowHarness) pingsAnswered() {
	h.locked(func(c *flowConn) { c.pings, c.pingSentAt = nil, time.Time{} })
}

// answerGuard has the client answer what the guard sent since before was
// forwarded.
func (h *flowHarness) answerGuard(t *testing.T, before int64) {
	t.Helper()
	out := h.conn.take()
	sent := len(pings(t, out))
	receiveAndAck(t, h, out, 0)
	if given := h.forwarded() - before; sent > 1 || (sent == 1) != (given > 0) {
		t.Fatalf("the guard sent %d PINGs and gave %d", sent, given)
	}
}

// forwarded is all the credit the server's stack was handed for downloads.
func (h *flowHarness) forwarded() (n int64) {
	h.locked(func(c *flowConn) {
		for _, s := range c.streams {
			n += s.downForwarded
		}
	})
	return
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
		h.locked(func(c *flowConn) {
			if !c.streams[id].down.parked {
				t.Fatalf("wave %d: not parked, took %v", wave, took)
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
	sendOn(t, h, 1, 4<<10)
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

// A client whose streams may each hold more than its whole connection window
// (h2Params: 16 MiB a stream, 6 MiB the connection): what the raises leave
// free is measured by the smaller. By the stream's it was more than there is,
// so no trickle ever had room, with the connection's window nearly unused.
func TestFlowRaisesOnAStreamWindowPastTheConnections(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 16<<20, 0)
	h.manualGuard()
	creditOn(h, 0, 6<<20-h2InitWindow)
	h.openRequest(1)
	sendAll(t, h)
	creditOn(h, 1, 8<<10)
	creditOn(h, 0, 8<<10)
	h.locked(func(c *flowConn) {
		c.streams[1].down.steps, c.smallStep = flowStepRun, true
		if limit, window := c.raiseLimit(), int64(6<<20); limit <= 0 || limit > window {
			t.Fatalf("raises go up to %d of a connection window of %d", limit, window)
		}
	})
	sendAll(t, h)
	before := h.forwarded()
	for round := 1; round <= 9; round++ {
		guardRoundAt(t, h, round)
		sendAll(t, h)
	}
	if h.forwarded() == before {
		t.Fatal("a stopped download got no trickle in 9 rounds")
	}
}

// What a round gives a download within the budget is held by the client too:
// a parked one raised after it in the same round gets what that leaves of the
// limit, not what there was before.
func TestFlowGuardRoundStaysWithinTheLimit(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 2)
	h.manualGuard()
	sendOn(t, h, 1, 8<<10)
	creditOn(h, 1, 8<<10)
	sendAll(t, h)
	var limit, holds int64
	h.locked(func(c *flowConn) {
		long := time.Now().Add(-time.Hour)
		live, parked := c.streams[1], c.streams[3]
		live.down.stuckSince, live.down.waiting = long, long
		parked.down.stuckSince, parked.down.waiting = long.Add(time.Second), long.Add(time.Second)
		parked.down.quiet = 2
		c.park(parked)
		// Ended bodies leave the limit room for one of them.
		limit = c.clientLimit()
		c.downEndedUnread += limit - c.totalHolds() - 2<<20
	})
	var out []byte
	h.locked(func(c *flowConn) {
		c.guardDue = time.Now()
		out = c.raiseStuck(time.Now(), nil)
		holds = c.totalHolds()
	})
	h.toServer.receive(t, out)
	if h.toServer.streams[1] <= 0 {
		t.Fatal("fixture: the live download got nothing")
	}
	if holds > limit {
		t.Fatalf("a round left the client %d to hold, %d past the limit", holds, holds-limit)
	}
}

// A download that sent all of the client's window waits for its reader alone,
// and no guard comes back for it. A wider window, by SETTINGS or for the stream
// alone, changes that: a reader that credits at half of the new one has read
// all it was sent and returns nothing.
func TestFlowWidenedWindowBringsTheGuardBack(t *testing.T) {
	for name, widen := range map[string]func(fr *http2.Framer){
		"SETTINGS": func(fr *http2.Framer) {
			fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
		},
		"WINDOW_UPDATE": func(fr *http2.Framer) { fr.WriteWindowUpdate(3, 6<<20-128<<10) },
	} {
		t.Run(name, func(t *testing.T) { widenedWindowGoesOn(t, widen) })
	}
}

func widenedWindowGoesOn(t *testing.T, widen func(fr *http2.Framer)) {
	h := openStreams(t, flowServerSendWindow, 128<<10, 2)
	h.manualGuard()
	creditOn(h, 0, 15<<20)
	sendOn(t, h, 1, 16<<10)
	creditOn(h, 1, 16<<10) // small steps on another stream: the limit stays
	for {
		n := h.toServer.streams[3]
		if n <= 0 {
			break
		}
		sendOn(t, h, 3, n)
		fireAndAck(t, h)
	}
	h.locked(func(c *flowConn) {
		if s := c.streams[3]; s.downSent != 128<<10 {
			t.Fatalf("fixture: %d sent", s.downSent)
		}
	})
	for round := 1; round <= 3; round++ { // of other downloads
		guardRoundAt(t, h, round)
	}
	if !slices.Contains(parkedIDs(h), 3) {
		t.Fatal("fixture: not parked")
	}
	h.locked(func(c *flowConn) { c.guardArmed = false }) // and it went
	h.fromClient(widen)
	for round := range 4 {
		sendOn(t, h, 3, h.toServer.streams[3])
		h.locked(func(c *flowConn) {
			if s := c.streams[3]; !c.guardArmed && c.downUnsent(s) <= 0 && s.downSent < 3<<20 {
				t.Fatalf("round %d: %d sent on a window of 6 MiB, and no guard to come", round, s.downSent)
			}
		})
		fireAndAck(t, h)
	}
	h.locked(func(c *flowConn) {
		if s := c.streams[3]; s.downSent < 3<<20 {
			t.Fatalf("%d sent on a window of 6 MiB: parked %v, stopped %v, waiting %v, guard armed %v",
				s.downSent, s.down.parked, s.down.stopped, !s.down.waiting.IsZero(), c.guardArmed)
		}
	})
}

// A download can hold no more than the governor's own most, whatever window
// the client gives: past 1 GiB there is nothing for the guard to come back for.
func TestFlowGuardLeavesADownloadAtTheMostACapAllows(t *testing.T) {
	for _, small := range []bool{false, true} {
		h := openStreams(t, 0, 4<<20, 1)
		h.manualGuard()
		h.c.down.max = 1 << 20
		creditOn(h, 0, 1<<30)
		sendOn(t, h, 1, 8<<10)
		if small {
			creditOn(h, 1, 8<<10)
		}
		for round := 1; round <= 12; round++ {
			sendAll(t, h)
			guardRoundAt(t, h, round)
		}
		h.locked(func(c *flowConn) {
			s := c.streams[1]
			if held := c.downHeld(s); held != 1<<20 {
				t.Fatalf("small credit %v: holds %d of the 1 MiB it may", small, held)
			}
			if c.guardArmed || !s.down.waiting.IsZero() {
				t.Fatalf("small credit %v: guard armed %v, waiting %v", small, c.guardArmed, !s.down.waiting.IsZero())
			}
		})
	}
}

// A download that holds more than twice its cap, as after the cap fell, and
// more than half the client's window: the guard goes by what it holds. Twice
// the cap was still less than that, so it had nothing for the download, and
// took a parked one for stopped.
func TestFlowGuardRaisesADownloadWhoseCapFell(t *testing.T) {
	for _, tc := range []struct {
		sendWindow int64
		parked     bool
	}{{0, false}, {flowServerSendWindow, false}, {flowServerSendWindow, true}} {
		h := openStreams(t, tc.sendWindow, 16<<20, 2)
		h.manualGuard()
		creditOn(h, 0, 1<<30-h2InitWindow)
		sendOn(t, h, 3, 8<<10)
		creditOn(h, 3, 8<<10) // small steps on another stream: the limit stays
		const held = 9 << 20
		h.locked(func(c *flowConn) {
			s := c.streams[1]
			more := held - c.downHeld(s)
			c.forwardDown(s, more)
			h.toServer.streams[1] += more
			s.down.cap = h2InitWindow
			if tc.parked {
				c.park(s)
				s.down.quiet = 2
			}
		})
		sendOn(t, h, 1, h.toServer.streams[1])
		for round := 1; round <= 3; round++ {
			guardRoundAt(t, h, round)
		}
		h.locked(func(c *flowConn) {
			s := c.streams[1]
			if got := c.downHeld(s); got <= held || s.down.stopped {
				t.Fatalf("%+v: holds %d of a window of 16 MiB after 3 rounds, parked %v, stopped %v", tc, got, s.down.parked, s.down.stopped)
			}
		})
	}
}

// A download that waits and is given window by other means than its reader's
// credit waits no more: SETTINGS or a raise that widen the client's window.
// It kept the wait, and the guard sent a PING for a stream with window left
// and lifted the limit for good.
func TestFlowAWiderWindowEndsTheWait(t *testing.T) {
	for name, widen := range map[string]func(fr *http2.Framer){
		"SETTINGS": func(fr *http2.Framer) {
			fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
		},
		"WINDOW_UPDATE": func(fr *http2.Framer) { fr.WriteWindowUpdate(1, 6<<20) },
	} {
		h := openStreams(t, flowServerSendWindow, 1<<20, 1)
		h.manualGuard()
		h.locked(func(c *flowConn) { c.streams[1].down.cap = h2InitWindow })
		sendAll(t, h)
		h.locked(func(c *flowConn) {
			if c.streams[1].down.waiting.IsZero() {
				t.Fatalf("%s: fixture: it does not wait", name)
			}
			c.streams[1].down.cap = 1 << 20
		})
		h.fromClient(widen)
		if h.toServer.streams[1] <= 0 {
			t.Fatalf("%s: fixture: no window came of it", name)
		}
		fireAndAck(t, h)
		h.locked(func(c *flowConn) {
			if s := c.streams[1].down; !s.waiting.IsZero() || !s.stuckSince.IsZero() || c.sendWindow == 0 {
				t.Fatalf("%s: waits %v, limit %d, with %d of window left", name, !s.waiting.IsZero(), c.sendWindow, c.downUnsent(c.streams[1]))
			}
		})
	}
}

// A raise from below a reader's point goes to it within the limit, and past it
// only as far as that leaves the client's connection window a reader's point.
// All of it went by the limit: a download a little short of its point was
// raised to its whole window in one round, and took what was left of the
// connection's from the downloads that read.
func TestFlowARaisePastThePointLeavesTheConnectionRoom(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 6<<20, 4)
	h.manualGuard()
	const conn = 15 << 20
	creditOn(h, 0, conn-h2InitWindow)
	sendOn(t, h, 1, 16<<10)
	creditOn(h, 1, 16<<10) // small steps: the limit stays
	creditOn(h, 0, 16<<10)
	const point = 3<<20 + flowSmallCredit
	h.locked(func(c *flowConn) {
		for id, hold := range map[uint32]int64{1: point, 3: point, 5: point, 7: 3 << 20} {
			s := c.streams[id]
			more := hold - c.downHeld(s)
			c.forwardDown(s, more)
			h.toServer.streams[id] += more
			s.down.cap = int32(hold)
		}
		// It opened on a connection where a download needed more before.
		c.streams[7].down.cap = 8 << 20
	})
	sendAll(t, h)
	for round := 1; round <= 6; round++ {
		guardRoundAt(t, h, round)
		sendAll(t, h)
	}
	h.locked(func(c *flowConn) {
		if held := c.downHeld(c.streams[7]); held < point {
			t.Errorf("the download holds %d, short of its reader's point, %d", held, point)
		}
		if left := h2InitWindow + c.downConnWindow; left < 2<<20 {
			t.Errorf("%d of the connection's window left", left)
		}
	})
}

// The same with a Firefox client, whose streams may each hold all of its
// connection's 12 MiB: one download that stops leaves half of them.
func TestFlowOneStoppedFirefoxDownloadLeavesTheConnectionRoom(t *testing.T) {
	h := firefoxClient(t)
	openFirefox(t, h, 1)
	sendOn(t, h, 1, 16<<10)
	creditOn(h, 1, 16<<10)
	creditOn(h, 0, 16<<10)
	// An earlier download needed a wide cap: later ones open with it.
	h.locked(func(c *flowConn) { c.downLearned.note(time.Now(), c.down.init, 24<<20) })
	openFirefox(t, h, 3)
	send := func(id uint32) int64 {
		var conn int64
		h.locked(func(c *flowConn) { conn = h2InitWindow + c.downConnWindow })
		n := max(min(h.toServer.streams[id], conn), 0)
		sendOn(t, h, id, n)
		return n
	}
	for round := 1; round <= 8; round++ {
		send(3)
		guardRoundAt(t, h, round)
	}
	send(3)
	h.locked(func(c *flowConn) {
		if sent := c.streams[3].downSent; sent < 4<<20 {
			t.Errorf("the stopped download got %d, short of the 4 MiB Firefox credits at", sent)
		}
	})
	openFirefox(t, h, 5)
	var got int64
	for round := 9; round <= 12; round++ {
		got += send(5)
		guardRoundAt(t, h, round)
	}
	if got += send(5); got < 4<<20 {
		t.Errorf("a new download got %d beside a stopped one, short of 4 MiB", got)
	}
}

// The guard lifts the limit of a client that has returned nothing in small
// steps. Downloads it had parked by then are no longer: one that stopped
// waits again, or nothing would look at it any more.
func TestFlowLiftedLimitParksNothing(t *testing.T) {
	h := openStreams(t, flowServerSendWindow, 4<<20, 2)
	h.manualGuard()
	sendAll(t, h)
	h.locked(func(c *flowConn) {
		s := c.streams[1]
		c.park(s)
		s.down.stopped, s.down.waiting = true, time.Time{}
	})
	guardRoundAt(t, h, 1)
	h.locked(func(c *flowConn) {
		if c.sendWindow != 0 {
			t.Fatalf("fixture: the limit is %d", c.sendWindow)
		}
		if s := c.streams[1].down; s.parked || s.stopped || s.waiting.IsZero() || !c.guardArmed {
			t.Fatalf("parked %v, stopped %v, waiting %v, guard armed %v", s.parked, s.stopped, !s.waiting.IsZero(), c.guardArmed)
		}
	})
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
