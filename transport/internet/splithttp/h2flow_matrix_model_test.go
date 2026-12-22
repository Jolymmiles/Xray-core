package splithttp

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2"
)

// Readers of three HTTP/2 stacks over a governed server with a budget: big
// downloads and short responses, readers that are slow, pause or stop.
// Each scenario runs once without a budget and once with one; whatever
// finishes without the budget has to finish with it, in no more than three
// times the rounds, and what the client holds unread stays bounded. A round
// is 200 ms of a synctest bubble's clock, which is the governor's too: the
// guard is its own timer, backing off as it does, and the client answers its
// PING at once.

type mxKind int

const (
	// Credit past half of a 6 MiB stream / 15 MiB connection window.
	mxChromium mxKind = iota
	// The same, and any of it at a read 5 s (25 rounds) after the last.
	mxChromiumTimer
	// 12 MiB raised windows, credit at 4 MiB read or 96 KiB left.
	mxFirefox
	// x/net: credit every 4 KiB read; 4 MiB stream, 1 GiB connection.
	mxGo
)

func (k mxKind) String() string {
	return [...]string{"Chromium", "Chromium+timer", "Firefox", "Go"}[k]
}

func (k mxKind) chromium() bool { return k == mxChromium || k == mxChromiumTimer }

type mxDl struct {
	size, speed int64
	openAt      int
	pause       [2]int // rounds [from, to); none when equal
	stopAt      int    // none when 0
	// Until srcUntil the server has no more than srcRate a round for it,
	// as an event stream: then all of it.
	srcUntil int
	srcRate  int64
}

func mxdl(size, speed int64) mxDl { return mxDl{size: size, speed: speed} }

const (
	mxRound       = 200 * time.Millisecond
	mxTimerRounds = int(flowCreditTimer / mxRound)
)

type mxState struct {
	id                  uint32
	d                   mxDl
	open, ended         bool
	got, read, credited int64
	lastWU              int
}

// mxRun returns how many rounds the downloads took to finish.
func mxRun(t *testing.T, kind mxKind, dls []mxDl, rounds int, budget int64) (took int, err error) {
	inBubble(t, func(t *testing.T) { took, err = mxRounds(t, kind, dls, rounds, budget) })
	return took, err
}

// passRound lets a round's time go by. The guard fires when its own time
// comes, and the client answers its PING then, see answerGuard.
func (h *flowHarness) passRound(t *testing.T) {
	t.Helper()
	h.pass(t, mxRound)
}

func (h *flowHarness) pass(t *testing.T, d time.Duration) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); {
		next := end
		h.locked(func(c *flowConn) {
			if c.guardArmed && c.guardAt.Before(next) {
				next = c.guardAt
			}
		})
		before := h.forwarded()
		time.Sleep(time.Until(next))
		synctest.Wait()
		h.answerGuard(t, before)
	}
	h.nobodyForgotten(t)
}

// nobodyForgotten checks that somebody will look again at every download that
// is out of window while the client's window is not used up: it stopped, and
// its own credit brings it back once its trickles went, or it waits and the
// guard comes. The client has answered every PING by then.
func (h *flowHarness) nobodyForgotten(t *testing.T) {
	t.Helper()
	h.locked(func(c *flowConn) {
		if c.guardProbe || len(c.pings) != 0 {
			t.Fatalf("%d PINGs unanswered, the guard waits for one: %v", len(c.pings), c.guardProbe)
		}
		for id, s := range c.streams {
			if c.downUnsent(s) > 0 && !s.down.waiting.IsZero() {
				t.Fatalf("stream %d waits with %d of window left", id, c.downUnsent(s))
			}
			if s.serverDone || c.downUnsent(s) > 0 || c.downMore(s) <= 0 {
				continue
			}
			if s.down.waiting.IsZero() && !s.down.stopped {
				t.Fatalf("stream %d is out of window and does not wait", id)
			}
			if (!s.down.stopped || s.down.tricklesLeft()) && !c.guardArmed {
				t.Fatalf("stream %d needs a guard that does not come, stopped %v", id, s.down.stopped)
			}
		}
	})
}

func mxRounds(t *testing.T, kind mxKind, dls []mxDl, rounds int, budget int64) (int, error) {
	var streamWin, connWin int64
	switch kind {
	case mxFirefox:
		streamWin, connWin = 12<<20, 12<<20
	case mxGo:
		streamWin, connWin = 4<<20, 1<<30
	default:
		streamWin, connWin = 6<<20, 15<<20
	}
	settingsWin := streamWin
	if kind == mxFirefox {
		settingsWin = 128 << 10
	}
	h := newFlowHarnessWindow(t, budget)
	t.Cleanup(func() { h.c.Close() })
	h.track()
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: uint32(settingsWin)})
		fr.WriteWindowUpdate(0, uint32(connWin-h2InitWindow))
	})
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
	}), 0)
	open := func(id uint32) {
		h.openRequest(id)
		if kind == mxFirefox {
			creditOn(h, id, streamWin-settingsWin)
		}
		receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: []byte{0x88}, EndHeaders: true})
		}), 0)
	}
	// A quiet event stream credited in a small step: the connection credits
	// in small steps, as a Chromium or Firefox reader's does.
	open(1)
	sendOn(t, h, 1, 16<<10)
	creditOn(h, 1, 16<<10)
	var connUnacked int64
	connLastWU := 0
	st := make([]*mxState, len(dls))
	for i, d := range dls {
		st[i] = &mxState{id: uint32(3 + 2*i), d: d, lastWU: d.openAt}
	}
	reserve := max(int64(flowServerSendWindow), streamWin)
	bound := flowServerSendWindow + reserve + 2*streamWin + int64(len(dls)+1)*(64<<10)
	var worst int64
	unread := func() (n int64) {
		for _, s := range st {
			n += s.got - s.read
		}
		return
	}
	trace := os.Getenv("MX_TRACE") == kind.String() && budget > 0
	for round := range rounds {
		for _, s := range st {
			if !s.open && s.d.openAt <= round {
				open(s.id)
				s.open = true
			}
		}
		// the server sends what the windows let it
		for _, s := range st {
			if !s.open || s.ended {
				continue
			}
			var conn int64
			h.locked(func(c *flowConn) { conn = c.downConnWindow })
			n := min(h.toServer.streams[s.id], conn, s.d.size-s.got)
			if round < s.d.srcUntil {
				n = min(n, s.d.srcRate*int64(round+1-s.d.openAt)-s.got)
			}
			if n > 0 {
				sendOn(t, h, s.id, n)
				s.got += n
			}
			if s.got == s.d.size {
				receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { fr.WriteData(s.id, true, nil) }), 0)
				s.ended = true
			}
		}
		// What the client holds is most before its readers take their share.
		held := unread()
		worst = max(worst, held)
		// the readers
		var connReadNow int64
		for _, s := range st {
			if !s.open || s.d.stopAt > 0 && round >= s.d.stopAt || round >= s.d.pause[0] && round < s.d.pause[1] {
				continue
			}
			r := min(s.got-s.read, s.d.speed)
			if r == 0 {
				continue
			}
			s.read += r
			connReadNow += r
			if s.ended {
				continue // a closed stream gets no stream credit
			}
			unacked := s.read - s.credited
			var send bool
			switch kind {
			case mxChromium, mxChromiumTimer:
				send = unacked > streamWin/2 || kind == mxChromiumTimer && round-s.lastWU >= mxTimerRounds
			case mxFirefox:
				send = unacked >= 4<<20 || streamWin-(s.got-s.credited) <= 96<<10
			case mxGo:
				send = unacked >= 4<<10
			}
			if send && unacked > 0 {
				creditOn(h, s.id, unacked)
				s.credited = s.read
				s.lastWU = round
			}
		}
		connUnacked += connReadNow
		if connUnacked > 0 {
			var conn int64
			h.locked(func(c *flowConn) { conn = c.downConnWindow })
			sentUnacked := connWin - conn
			var send bool
			switch kind {
			case mxChromium, mxChromiumTimer:
				send = connUnacked > connWin/2 || kind == mxChromiumTimer && connReadNow > 0 && round-connLastWU >= mxTimerRounds
			case mxFirefox:
				send = connUnacked >= 4<<20 || connWin-sentUnacked <= 96<<10
			case mxGo:
				send = connUnacked >= 4<<10
			}
			if send {
				creditOn(h, 0, connUnacked)
				connUnacked = 0
				connLastWU = round
			}
		}
		h.passRound(t)
		if trace {
			h.locked(func(c *flowConn) {
				var b strings.Builder
				fmt.Fprintf(&b, "r%d total %d limit %d sw %d unread %d:", round, c.totalHolds(), c.clientLimit(), c.sendWindow, held)
				for _, s := range st {
					if f := c.streams[s.id]; f != nil {
						fmt.Fprintf(&b, " [%d h%d c%d %v%v L%d q%d]", s.id, heldOf(c, s.id)>>10, f.down.cap>>10, f.down.parked, f.down.stopped, f.down.creditLevel>>10, f.down.quiet)
					}
				}
				t.Log(b.String())
			})
		}
		if budget > 0 && held > bound {
			return round, fmt.Errorf("%v: round %d: the client holds %d unread, past %d", kind, round, held, bound)
		}
		finished := true
		for _, s := range st {
			if !s.open || !s.ended && s.d.stopAt == 0 {
				finished = false
			}
		}
		if finished {
			return round, nil
		}
	}
	var stalled []string
	h.locked(func(c *flowConn) {
		for _, s := range st {
			if s.ended || s.d.stopAt > 0 {
				continue
			}
			line := fmt.Sprintf("stream %d got %d of %d read %d credited %d", s.id, s.got, s.d.size, s.read, s.credited)
			if f := c.streams[s.id]; f != nil {
				line += fmt.Sprintf(" quiet %d parked %v stopped %v waiting %v", f.down.quiet, f.down.parked, f.down.stopped, !f.down.waiting.IsZero())
			}
			stalled = append(stalled, line)
		}
	})
	var conn int64
	h.locked(func(c *flowConn) { conn = c.downConnWindow })
	return rounds, fmt.Errorf("%v: not finished in %d rounds (worst unread %d, conn window left %d): %v", kind, rounds, worst, conn, stalled)
}

var mxKinds = []mxKind{mxChromium, mxChromiumTimer, mxFirefox, mxGo}

type mxScenario struct {
	name string
	dls  []mxDl
}

func mxRepeat(n int, d mxDl) []mxDl {
	v := make([]mxDl, n)
	for i := range v {
		v[i] = d
	}
	return v
}

func mxScenarios() []mxScenario {
	const M = 1 << 20
	var out []mxScenario
	out = append(out, mxScenario{"speeds", []mxDl{mxdl(24*M, M), mxdl(24*M, M/4), mxdl(24*M, 2*M), mxdl(8*M, M/16)}})
	browse := mxRepeat(6, mxdl(24*M, M))
	for i := range 20 {
		size := int64(M)
		if i%2 == 0 {
			size = 200 << 10
		}
		d := mxdl(size, M/2)
		d.openAt = 5 * i
		browse = append(browse, d)
	}
	out = append(out, mxScenario{"downloads and short responses", browse})
	stop := mxRepeat(4, mxdl(24*M, M))
	stop[0].stopAt, stop[1].stopAt = 10, 10
	out = append(out, mxScenario{"two readers stop for good", stop})
	one := mxRepeat(4, mxdl(24*M, M))
	one[0].stopAt = 10
	out = append(out, mxScenario{"one reader stops for good", one})
	early := mxRepeat(3, mxdl(24*M, M))
	early[0].stopAt = 3
	out = append(out, mxScenario{"one reader stops early", early})
	late := mxRepeat(3, mxdl(24*M, M))
	late[0].stopAt, late[1].stopAt = 5, 5
	d := mxdl(16*M, M)
	d.openAt = 40
	late = append(late, d)
	d = mxdl(16*M, M/2)
	d.openAt = 45
	late = append(late, d)
	out = append(out, mxScenario{"new downloads after stopped readers", late})
	four := mxRepeat(4, mxdl(24*M, M))
	for i := range four {
		four[i].stopAt = 2
	}
	d = mxdl(16*M, M)
	d.openAt = 20
	four = append(four, d)
	out = append(out, mxScenario{"four readers stop early, then a download", four})
	pause := mxRepeat(4, mxdl(24*M, M))
	for i := range pause {
		pause[i].pause = [2]int{5, 60}
	}
	out = append(out, mxScenario{"all pause", pause})
	// From five stopped readers on, the stopped ones held the budget while
	// parked ones filled their room, and a Go client's live downloads got a
	// frame a round.
	for _, n := range []int{4, 5, 6, 7, 8, 10} {
		v := mxRepeat(n+2, mxdl(24*M, M))
		for i := range n {
			v[i].stopAt = 2 + i%3
		}
		out = append(out, mxScenario{fmt.Sprintf("%d of %d readers stop early", n, n+2), v})
	}
	slow := append(mxRepeat(3, mxdl(24*M, M/8)), mxdl(24*M, M))
	out = append(out, mxScenario{"three slow readers and a fast one", slow})
	mixed := mxRepeat(4, mxdl(24*M, M))
	mixed[0].stopAt = 4
	mixed[1].pause = [2]int{4, 80}
	mixed[2].pause = [2]int{6, 40}
	out = append(out, mxScenario{"a stop, a long pause and a pause", mixed})
	eight := mxRepeat(8, mxdl(24*M, M/4))
	for i := range eight {
		if i%2 == 0 {
			eight[i].stopAt = 6 + i
		}
	}
	out = append(out, mxScenario{"eight slow readers, half stop", eight})
	out = append(out, mxScenario{"many", mxRepeat(12, mxdl(8*M, M/2))})
	// An event stream that turns into a download, its reader's last credit
	// (Chromium's 5 s timer) well short of where it credits a download.
	sse := mxRepeat(4, mxdl(24*M, M))
	sse[0].srcUntil, sse[0].srcRate = 40, 4<<10
	out = append(out, mxScenario{"an event stream turns into a download", sse})
	sse3 := append([]mxDl(nil), sse...)
	for i := 1; i < len(sse3); i++ {
		sse3[i].stopAt = 3
	}
	out = append(out, mxScenario{"an event stream turns into a download, three stopped", sse3})
	var ended []mxDl
	for i := range 10 {
		d := mxdl(3*M, M)
		d.openAt = 3 * i
		if i%3 == 0 {
			d.stopAt = 3*i + 2
		}
		ended = append(ended, d)
	}
	ended = append(ended, mxdl(24*M, M))
	out = append(out, mxScenario{"ended bodies some unread", ended})
	return out
}

// TestFlowMatrixRounds prints rounds without and with a budget for every
// scenario, for tuning: FLOW_MATRIX=1 go test -run TestFlowMatrixRounds -v,
// MX_ONLY to pick scenarios.
func TestFlowMatrixRounds(t *testing.T) {
	if os.Getenv("FLOW_MATRIX") == "" {
		t.Skip("set FLOW_MATRIX=1")
	}
	only := os.Getenv("MX_ONLY")
	for _, sc := range mxScenarios() {
		if only != "" && !strings.Contains(sc.name, only) {
			continue
		}
		for _, kind := range mxKinds {
			show := func(n int, err error) string {
				if err != nil {
					return "FAIL " + strings.SplitN(err.Error(), "\n", 2)[0]
				}
				return fmt.Sprint(n)
			}
			base := show(mxRun(t, kind, sc.dls, 3000, 0))
			with := show(mxRun(t, kind, sc.dls, 3000, flowServerSendWindow))
			t.Logf("%s / %v: without %s, with %s", sc.name, kind, base, with)
		}
	}
}

// Where no budget leaves the client's own windows enough to go on, a budget
// must too, at no more than three times the rounds. Left out: Chromium with
// readers stopped before new downloads open. What the stopped readers hold
// can pass half of Chromium's 15 MiB connection window, which it credits
// only once half is read, and the new downloads then never get connection
// credit, with or without a budget, as the readers' timing falls.
func TestFlowABudgetSlowsNoScenarioPastThreeTimes(t *testing.T) {
	if testing.Short() {
		t.Skip("long")
	}
	var fails []string
	for _, sc := range mxScenarios() {
		for _, kind := range mxKinds {
			if (strings.Contains(sc.name, "then a download") || sc.name == "new downloads after stopped readers") && kind.chromium() {
				continue
			}
			base, err := mxRun(t, kind, sc.dls, 3000, 0)
			if err != nil {
				continue
			}
			if _, err := mxRun(t, kind, sc.dls, 3*base+30, flowServerSendWindow); err != nil {
				fails = append(fails, fmt.Sprintf("%s (without a budget %d rounds): %v", sc.name, base, err))
			}
		}
	}
	if len(fails) > 0 {
		t.Fatal(strings.Join(fails, "\n"))
	}
}

// Twelve Chromium downloads at once keep within half as many rounds again as
// without a budget: each raised to half its window uses all the room of the
// limit, which a raise past that leaves the connection's reader.
func TestFlowManyChromiumDownloadsKeepPace(t *testing.T) {
	var dls []mxDl
	for _, sc := range mxScenarios() {
		if sc.name == "many" {
			dls = sc.dls
		}
	}
	for _, kind := range []mxKind{mxChromium, mxChromiumTimer} {
		base, err := mxRun(t, kind, dls, 3000, 0)
		if err != nil {
			t.Fatal(err)
		}
		with, err := mxRun(t, kind, dls, 3000, flowServerSendWindow)
		if err != nil {
			t.Fatal(err)
		}
		if with > base+base/2+10 {
			t.Fatalf("%v: %d -> %d rounds", kind, base, with)
		}
	}
}

// Downloads read as Chromium reads them: credit comes back only once half
// of a stream's window, or of the connection's, has been read. A reader
// slower than a window per guard delay looks stopped for a round, and its
// download is parked; parked ones are raised again in turn, or none of
// them would ever get credit back.
//
// Four 24 MiB downloads on Chromium's windows next to a quiet stream
// credited in small steps. Each round the server sends what it may, each
// reader reads 1 MiB but the paused ones over rounds [from, to), and a
// guard delay passes. Returns what did not finish.
func chromiumReaders(t *testing.T, paused []uint32, from, to int) []string {
	return chromiumReadersAfter(t, flowServerSendWindow, false, paused, from, to)
}

// chromiumReadersAfter is chromiumReaders on a budget of budget, the quiet
// stream's credit four 16 KiB WINDOW_UPDATEs in one read when batched:
// Chromium's timer credits, 5 s apart as it sent them, that a stalled path
// delivered together.
func chromiumReadersAfter(t *testing.T, budget int64, batched bool, paused []uint32, from, to int) []string {
	const (
		want     = 24 << 20
		perRound = 1 << 20
		stream   = 6 << 20
		conn     = 15 << 20
	)
	h := newFlowHarnessWindow(t, budget)
	h.track()
	h.manualGuard()
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: stream})
		fr.WriteWindowUpdate(0, conn-h2InitWindow)
	})
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: stream})
	}), 0)
	openResponse(t, h, 1)
	var quiet int64 = 16 << 10
	if batched {
		quiet = 64 << 10
	}
	sendOn(t, h, 1, quiet)
	h.fromClient(func(fr *http2.Framer) {
		for range quiet / (16 << 10) {
			fr.WriteWindowUpdate(1, 16<<10)
		}
	})
	ids := []uint32{3, 5, 7, 9}
	for _, id := range ids {
		openResponse(t, h, id)
	}
	got, read, credited := map[uint32]int64{}, map[uint32]int64{}, map[uint32]int64{}
	var connRead, connCredited int64 = 0, quiet
	done := 0
	for round := 0; round < 600 && done < len(ids); round++ {
		for _, id := range ids {
			if got[id] >= want {
				continue
			}
			var cw int64
			h.locked(func(c *flowConn) { cw = c.downConnWindow })
			if n := min(h.toServer.streams[id], cw, want-got[id]); n > 0 {
				sendOn(t, h, id, n)
				got[id] += n
				if got[id] >= want {
					receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { fr.WriteData(id, true, nil) }), 0)
					done++
				}
			}
		}
		for _, id := range ids {
			isPaused := false
			for _, p := range paused {
				isPaused = isPaused || p == id
			}
			if isPaused && round >= from && round < to {
				continue
			}
			r := min(got[id]-read[id], perRound)
			read[id] += r
			connRead += r
			if owed := read[id] - credited[id]; owed > stream/2 || read[id] == want && owed > 0 {
				if got[id] < want {
					creditOn(h, id, owed)
				}
				credited[id] = read[id]
			}
		}
		if owed := connRead - connCredited + quiet; owed > conn/2 {
			creditOn(h, 0, owed)
			connCredited += owed
		}
		fireAndAck(t, h)
	}
	var stalled []string
	h.locked(func(c *flowConn) {
		for _, id := range ids {
			if got[id] >= want {
				continue
			}
			s := c.streams[id]
			stalled = append(stalled, fmt.Sprintf("stream %d stalled at %d: read %d, credited %d, quiet %d, parked %v, stopped %v",
				id, got[id], read[id], credited[id], s.down.quiet, s.down.parked, s.down.stopped))
		}
	})
	return stalled
}

func TestFlowChromiumReadersAllFinish(t *testing.T) {
	for _, tc := range []struct {
		name   string
		paused []uint32
	}{{"none paused", nil}, {"one paused", []uint32{3}}, {"two paused", []uint32{3, 5}}} {
		t.Run(tc.name, func(t *testing.T) {
			if stalled := chromiumReaders(t, tc.paused, 3, 40); len(stalled) > 0 {
				t.Fatal(strings.Join(stalled, "\n"))
			}
		})
	}
}

// Chromium's timer credits on a quiet stream, delivered together, look like
// a reader that credits as it reads: the readers that credit at half their
// window, which never credited yet, still get to it, on the default budget
// and on one of 512 KiB, under half Chromium's 6 MiB stream window, where
// the limit leaves room for one reader to get to where it credits.
func TestFlowChromiumReadersFinishPastBatchedTimerCredit(t *testing.T) {
	for _, budget := range []int64{flowServerSendWindow, 512 << 10} {
		if stalled := chromiumReadersAfter(t, budget, true, nil, 0, 0); len(stalled) > 0 {
			t.Fatalf("budget %d:\n%s", budget, strings.Join(stalled, "\n"))
		}
	}
}
