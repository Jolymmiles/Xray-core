package splithttp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// What the guard shows on the wire: its PINGs are records of one size from
// the server, and the client's ACKs, at moments the guard picks. They go when
// a round has credit to give, and a connection on which nothing is stuck
// draws none, whatever its readers' pace. Real HTTP/2 stacks and the guard's
// own timer, on a synctest bubble's clock.

// pingTap counts the PINGs, ACKs left out, in what a lagLink carries.
type pingTap struct {
	buf   bytes.Buffer
	count atomic.Int64
}

func tapPings(l *lagLink) *pingTap {
	p := &pingTap{}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tap = func(b []byte) {
		p.buf.Write(b)
		for p.buf.Len() >= h2FrameHeader {
			head := p.buf.Bytes()[:h2FrameHeader]
			size := h2FrameHeader + int(head[0])<<16 + int(head[1])<<8 + int(head[2])
			if p.buf.Len() < size {
				return
			}
			if head[3] == h2Ping && head[4]&h2FlagAck == 0 {
				p.count.Add(1)
			}
			p.buf.Next(size)
		}
	}
	return p
}

// guardPingsStand serves "/idle", 64 KiB and then nothing, and "/down",
// without end, governed and with the default limit, to the XHTTP client, or
// with goClient to a client that credits as Go's does. The PINGs that sample
// the round trip once a second, where the kernel does not vouch for it, are
// kept off: those left are the guard's.
func guardPingsStand(t *testing.T, rtt time.Duration, goClient bool) (s *lagStand, pings *pingTap, stop func()) {
	t.Helper()
	s, stop = newLagStand(t, lagSetup{rtt: rtt, up: testUp, down: testDown, sendWindow: flowServerSendWindow, goClient: goClient},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, 64<<10))
			w.(http.Flusher).Flush()
			if r.URL.Path == "/idle" {
				<-r.Context().Done()
				return
			}
			for {
				if _, err := w.Write(make([]byte, 32<<10)); err != nil {
					return
				}
			}
		}))
	pings = tapPings(s.toClient)
	return s, pings, stop
}

// startReading opens path and reads its first 64 KiB as an Xray client does,
// 8 KiB at a time. The guard's PINGs count from here on.
func startReading(t *testing.T, s *lagStand, pings *pingTap, path string) io.ReadCloser {
	t.Helper()
	resp, err := s.client.Get("http://x" + path)
	if err != nil {
		t.Fatal(err)
	}
	for range 8 {
		if _, err := io.ReadFull(resp.Body, make([]byte, 8<<10)); err != nil {
			t.Fatal(err)
		}
	}
	s.server.mu.Lock()
	s.server.lastPing = time.Now().AddDate(1, 0, 0)
	s.server.mu.Unlock()
	pings.count.Store(0)
	return resp.Body
}

// A download its reader paces is out of window most of the time and gets
// credit all the same, from a reader that credits as it reads, as Go's does.
// The guard found some stream waiting whenever it fired
// and sent a PING, 4 a second for as long as the download lasted; and a
// reader slower than a guard delay per credit was raised to half the client's
// window and then given the budget, 4 MiB to hold for one that takes 2 KiB/s.
func TestFlowReaderPacedDownloadDrawsNoGuardPing(t *testing.T) {
	for _, rate := range []int{2 << 10, 10 << 10, 100 << 10, 1 << 20, 8 << 20} {
		for _, rtt := range []time.Duration{20 * time.Millisecond, 100 * time.Millisecond} {
			t.Run(fmt.Sprintf("%d KiB per second at %v", rate>>10, rtt), func(t *testing.T) {
				inBubble(t, func(t *testing.T) {
					s, pings, stop := guardPingsStand(t, rtt, true)
					defer stop()
					body := startReading(t, s, pings, "/down")
					defer body.Close()
					var most int64
					buf := make([]byte, 8<<10)
					piece := max(min(rate/100, len(buf)), 4<<10)
					for end := time.Now().Add(30 * time.Second); time.Now().Before(end); {
						if _, err := io.ReadFull(body, buf[:piece]); err != nil {
							t.Fatal(err)
						}
						time.Sleep(time.Duration(piece) * time.Second / time.Duration(rate))
						s.server.mu.Lock()
						most = max(most, s.server.clientHolds())
						s.server.mu.Unlock()
					}
					t.Logf("%d guard PINGs in 30 s, the client held at most %d KiB", pings.count.Load(), most>>10)
					if n := pings.count.Load(); n != 0 {
						t.Errorf("%d guard PINGs beside a download that goes on", n)
					}
					// One that takes less than a new stream's window in a round
					// trip needs little more than that.
					if rate <= 1<<20 && most > 2*flowStartWindow {
						t.Errorf("a reader of %d KiB/s holds %d KiB, want at most %d", rate>>10, most>>10, 2*flowStartWindow>>10)
					}
				})
			})
		}
	}
}

// A reader that stops for good, as an application that paused does, draws a
// PING only with each of its trickles, 8 in ten minutes, and none after that.
func TestFlowStoppedReaderDrawsAPingPerTrickle(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		s, pings, stop := guardPingsStand(t, 50*time.Millisecond, false)
		defer stop()
		body := startReading(t, s, pings, "/down")
		defer body.Close()
		time.Sleep(20 * time.Minute)
		early := pings.count.Load()
		t.Logf("%d guard PINGs in 20 minutes", early)
		// Rounds 2, 4 ... 128 of its silence, and one for Chromium's timer.
		if early < 1 || early > 8 {
			t.Errorf("%d guard PINGs to a stopped reader in 20 minutes, want 1 to 8", early)
		}
		time.Sleep(20 * time.Minute)
		if later := pings.count.Load() - early; later != 0 {
			t.Errorf("%d guard PINGs in the 20 minutes after", later)
		}
	})
}

// The guard's first PING may be the first to learn the round trip, and with
// it that the guard's delay was short: its ACK gives the download it was sent
// for what it needs all the same.
func TestFlowGuardPingThatLearnsTheRoundTripGives(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		s, pings, stop := guardPingsStand(t, 300*time.Millisecond, false)
		defer stop()
		s.server.mu.Lock()
		s.server.lastPing = time.Now().AddDate(1, 0, 0) // no PING before it
		s.server.mu.Unlock()
		resp, err := s.client.Get("http://x/down")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		forwarded := func() (n int64) {
			s.server.mu.Lock()
			defer s.server.mu.Unlock()
			for _, st := range s.server.streams {
				n += st.downForwarded
			}
			return
		}
		before := forwarded()
		for pings.count.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(310 * time.Millisecond)
		if after := forwarded(); after <= before {
			t.Fatalf("the ACK of the guard's PING gave %d", after-before)
		}
	})
}

// Idle responses, whose windows the server has left, and a download beside
// them that comes and goes, from a reader that credits as it reads: nothing is
// stuck, so nothing draws a PING.
func TestFlowIdleResponsesDrawNoGuardPing(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		s, pings, stop := guardPingsStand(t, 50*time.Millisecond, true)
		defer stop()
		for range 3 {
			defer startReading(t, s, pings, "/idle").Close()
		}
		body := startReading(t, s, pings, "/down")
		if _, err := io.CopyN(io.Discard, body, 32<<20); err != nil {
			t.Fatal(err)
		}
		body.Close()
		time.Sleep(20 * time.Minute)
		if n := pings.count.Load(); n != 0 {
			t.Errorf("%d guard PINGs with nothing stuck", n)
		}
	})
}

// The XHTTP client credits a download as Chromium does, only once about half
// of its 6 MiB window is read or 5 s after it last did, so the guard treats it
// as it does Chromium:
// a download past the 208 KiB a stream starts with waits for a guard round,
// is raised to where such a reader credits, and one whose reader takes less
// than that in a round is raised to the client's whole window, as much as a
// stock server would send it. That is two PINGs, three for a reader whose
// half window takes longer than a guard delay to read, all at the start: then
// none for as long as the download lasts. A reader under some 13 KiB/s is
// another matter: what it read in 5 s is a small credit, which the guard takes
// for the level its reader credits at, and it draws one about every 50 s.
func TestFlowChromiumReaderDrawsGuardPingsOnlyAtItsStart(t *testing.T) {
	for _, rate := range []int{2 << 10, 10 << 10, 100 << 10, 1 << 20, 8 << 20} {
		for _, rtt := range []time.Duration{20 * time.Millisecond, 100 * time.Millisecond} {
			t.Run(fmt.Sprintf("%d KiB per second at %v", rate>>10, rtt), func(t *testing.T) {
				inBubble(t, func(t *testing.T) {
					s, pings, stop := guardPingsStand(t, rtt, false)
					defer stop()
					body := startReading(t, s, pings, "/down")
					defer body.Close()
					var most, early int64 = 0, -1
					length, late := 30*time.Second, int64(0)
					if int64(rate)*int64(flowCreditTimer/time.Second) < flowSmallCredit {
						length = 10 * time.Minute
						late = int64(length / (45 * time.Second))
					}
					buf := make([]byte, 8<<10)
					piece := max(min(rate/100, len(buf)), 4<<10)
					start := time.Now()
					for end := start.Add(length); time.Now().Before(end); {
						if early < 0 && time.Since(start) >= flowCreditTimer {
							early = pings.count.Load()
						}
						if _, err := io.ReadFull(body, buf[:piece]); err != nil {
							t.Fatal(err)
						}
						time.Sleep(time.Duration(piece) * time.Second / time.Duration(rate))
						s.server.mu.Lock()
						most = max(most, s.server.clientHolds())
						s.server.mu.Unlock()
					}
					n := pings.count.Load()
					t.Logf("%d guard PINGs in %v, %d of them in the first 5 s, the client held at most %d KiB", n, length, early, most>>10)
					if early > 3 || n-early > late {
						t.Errorf("%d guard PINGs in the first 5 s and %d after, want at most 3 and %d", early, n-early, late)
					}
					if most > flowBrowserWindow {
						t.Errorf("the client held %d KiB, past its own window of %d", most>>10, flowBrowserWindow>>10)
					}
				})
			})
		}
	}
}

// tapWindowUpdates counts the client's WINDOW_UPDATEs of the connection, and
// its writes.
func tapWindowUpdates(l *lagLink) (conn, writes *atomic.Int64) {
	conn, writes = &atomic.Int64{}, &atomic.Int64{}
	var buf bytes.Buffer
	preface := len(http2.ClientPreface)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tap = func(b []byte) {
		writes.Add(1)
		buf.Write(b)
		if preface > 0 {
			preface -= len(buf.Next(preface))
		}
		for preface == 0 && buf.Len() >= h2FrameHeader {
			head := buf.Bytes()[:h2FrameHeader]
			size := h2FrameHeader + int(head[0])<<16 + int(head[1])<<8 + int(head[2])
			if buf.Len() < size {
				return
			}
			if head[3] == h2WindowUpdate && binary.BigEndian.Uint32(head[5:])&(1<<31-1) == 0 {
				conn.Add(1)
			}
			buf.Next(size)
		}
	}
	return conn, writes
}

// The governor hands connection credit on as the stack gives it. Under it the
// XHTTP client's stack credits a stream as it is read, but the connection
// still at half its window, as Chromium does: given back as DATA arrives, that
// credit went in writes of its own, half as many again as the stream's.
func TestGovernedXHTTPClientHoldsConnectionCredit(t *testing.T) {
	const size = 32 << 20
	inBubble(t, func(t *testing.T) {
		s, stop := newLagStand(t, lagSetup{rtt: 40 * time.Millisecond, governed: true},
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.CopyN(w, zeroReader{}, size)
			}))
		defer stop()
		conn, writes := tapWindowUpdates(s.toServer)
		resp, err := s.client.Get("http://x/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, resp.Body, make([]byte, 8<<10)); n != size {
			t.Fatalf("read %d of %d bytes: %v", n, size, err)
		}
		t.Logf("%d writes, %d connection WINDOW_UPDATEs", writes.Load(), conn.Load())
		// One in the preface, then one for each half of 15 MiB.
		if n := conn.Load(); n < 1 || n > 6 {
			t.Errorf("%d connection WINDOW_UPDATEs in a download of %d MiB, want 1 to 6", n, size>>20)
		}
	})
}

// A download that ends before the XHTTP client credits it, at about 3 MiB,
// teaches the server's governor nothing by its credit. The guard round that
// raised it does: the next downloads start where that round left the first,
// and none of them stops for a guard delay again, however long the connection
// was idle.
func TestFlowShortChromiumDownloadsStallOnlyOnce(t *testing.T) {
	for _, size := range []int64{1 << 20, 2 << 20} {
		for _, rtt := range []time.Duration{20 * time.Millisecond, 100 * time.Millisecond} {
			t.Run(fmt.Sprintf("%d MiB at %v", size>>20, rtt), func(t *testing.T) {
				inBubble(t, func(t *testing.T) {
					s, pings, stop := guardPingsStand(t, rtt, false)
					defer stop()
					for i, idle := range []time.Duration{0, 0, 0, 65 * time.Second, 5 * time.Minute, time.Hour} {
						time.Sleep(idle)
						before, start := pings.count.Load(), time.Now()
						resp, err := s.client.Get("http://x/down")
						if err != nil {
							t.Fatal(err)
						}
						if _, err := io.CopyN(io.Discard, resp.Body, size); err != nil {
							t.Fatal(err)
						}
						took := time.Since(start)
						resp.Body.Close()
						s.server.mu.Lock()
						s.server.lastPing = time.Now().AddDate(1, 0, 0) // only the guard's from here on
						s.server.mu.Unlock()
						n := pings.count.Load() - before
						t.Logf("download %d took %v and drew %d PINGs", i, took, n)
						if i == 0 {
							continue
						}
						if n != 0 {
							t.Errorf("download %d drew %d guard PINGs, want none after the first", i, n)
						}
						if took > 2*rtt {
							t.Errorf("download %d took %v, want at most two round trips", i, took)
						}
					}
				})
			})
		}
	}
}

// Later downloads start where the reader credits only once a guard round has
// lifted the connection's limit. While the limit holds, credit alone taught the
// connection, so the client returns some without a round, and downloads that
// started at half its window would use the limit up.
func TestFlowDownStartKeepsTheConnectionLimit(t *testing.T) {
	c := newFlowConn(&scriptConn{}, flowDefault, flowDefault)
	c.clientInit, c.sendWindow = 6<<20, 4<<20
	now := time.Now()
	c.downLearned.note(now, c.down.init, c.down.init+256<<10)
	later := now.Add(time.Hour)
	if got, want := c.downStart(later), max(c.down.init, flowStartWindow); got != want {
		t.Errorf("with the limit on a download starts at %d, want %d", got, want)
	}
	c.liftLimit()
	if got, want := c.downStart(later), int32(c.readerPoint()); got != want {
		t.Errorf("with the limit lifted a download starts at %d, want %d", got, want)
	}
}

// Idle responses beside downloads of the XHTTP client draw nothing of their
// own: the connection's first download waits for one guard round to be
// raised to where its reader credits, and the next starts there.
func TestFlowIdleResponsesBesideChromiumDownloads(t *testing.T) {
	inBubble(t, func(t *testing.T) {
		s, pings, stop := guardPingsStand(t, 50*time.Millisecond, false)
		defer stop()
		for range 3 {
			defer startReading(t, s, pings, "/idle").Close()
		}
		time.Sleep(time.Minute)
		if n := pings.count.Load(); n != 0 {
			t.Fatalf("%d guard PINGs from idle responses alone", n)
		}
		for i := range 2 {
			before := pings.count.Load()
			resp, err := s.client.Get("http://x/down")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.CopyN(io.Discard, resp.Body, 32<<20); err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if n := pings.count.Load() - before; n > 1-int64(i) {
				t.Errorf("download %d drew %d guard PINGs, want at most %d", i, n, 1-i)
			}
		}
		early := pings.count.Load()
		time.Sleep(20 * time.Minute)
		if n := pings.count.Load() - early; n != 0 {
			t.Errorf("%d guard PINGs once the downloads ended", n)
		}
	})
}

// The same on frames: an open response that never had DATA, as of a
// stream-up POST, is parked with its whole window unused beside a download
// that got stuck. It took no raise and never stopped, so it brought the guard
// back every 5 s for good.
func TestFlowIdleStreamDoesNotKeepTheGuard(t *testing.T) {
	h := newFlowHarnessWindow(t, flowServerSendWindow)
	h.track()
	h.manualGuard()
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 4 << 20})
		fr.WriteWindowUpdate(0, 1<<30)
	})
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
	}), 0)
	openResponse(t, h, 1)
	openResponse(t, h, 3)
	sendAllowed(t, h, 1, 16<<10)
	creditOn(h, 0, 16<<10)
	creditOn(h, 1, 16<<10)
	for round := range 2 {
		if sendAllowed(t, h, 1, 1<<30) <= 0 {
			t.Fatalf("round %d: the download got nothing", round)
		}
		fireAndAck(t, h)
	}
	if !slices.Contains(parkedIDs(h), 3) {
		t.Fatal("the idle stream still takes its window out of the budget")
	}
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { fr.WriteData(1, true, nil) }), 1)
	for round := 0; ; round++ {
		var armed bool
		h.locked(func(c *flowConn) { armed = c.guardArmed })
		if !armed {
			return
		}
		if round == 2 {
			t.Fatal("the guard comes back for an idle stream alone")
		}
		fireAndAck(t, h)
	}
}

// Idle responses whose unused windows take all the budget leave it to a
// download that needs it: one that holds no more than its frame, and whose
// reader returns nothing before half its window, waits for them alone.
func TestFlowIdleWindowsLeaveTheBudgetToADownload(t *testing.T) {
	// 320, less the first, take the budget with the frame every stream may hold alone.
	for _, idle := range []int{40, 320} {
		t.Run(fmt.Sprint(idle), func(t *testing.T) { idleWindowsLeaveTheBudget(t, idle) })
	}
}

func idleWindowsLeaveTheBudget(t *testing.T, idle int) {
	h := openStreams(t, flowServerSendWindow, 6<<20, idle)
	h.manualGuard()
	sendOn(t, h, 1, 16<<10)
	creditOn(h, 1, 16<<10)
	if idle > 40 { // those that got more than the frame are gone
		h.fromClient(func(fr *http2.Framer) {
			for id := uint32(1); id < 80; id += 2 {
				fr.WriteRSTStream(id, http2.ErrCodeCancel)
			}
		})
	}
	id := uint32(2*idle + 1)
	openResponse(t, h, id)
	if got := h.toServer.streams[id]; got != flowShownLimited {
		t.Fatalf("fixture: the download opened with %d", got)
	}
	var got int64
	for round := 0; round < 4 && got < 3<<20; round++ {
		n := h.toServer.streams[id]
		sendOn(t, h, id, n)
		got += n
		fireAndAck(t, h)
	}
	if got < 3<<20 {
		t.Fatalf("the download got %d in 4 rounds, short of where its reader credits", got)
	}
}

// A quiet event stream lives through the guard rounds of other downloads with
// window left. That is no silence of its reader: when it turns into a
// download and runs out, its rounds start then.
func TestFlowIdleRoundsDoNotUseUpTheTrickles(t *testing.T) {
	h := oneStoppedAtLevel(t)
	h.openRequest(3)
	sendOn(t, h, 3, 16<<10)
	creditOn(h, 3, 16<<10)
	var idle, before, after int64
	h.locked(func(c *flowConn) { idle = c.streams[3].downForwarded })
	for range 300 {
		h.locked(func(c *flowConn) { c.unstick(time.Now().Add(time.Hour), nil) })
	}
	h.locked(func(c *flowConn) { before = c.streams[3].downForwarded })
	if before != idle {
		t.Fatalf("the idle stream was given %d on top of the window it does not use", before-idle)
	}
	sendOn(t, h, 3, h.toServer.streams[3])
	for range 8 {
		fireAndAck(t, h)
		sendAll(t, h)
	}
	h.locked(func(c *flowConn) { after = c.streams[3].downForwarded })
	if after == before {
		t.Fatal("a download that was an idle stream for 300 rounds gets nothing once it is stuck")
	}
}

// Downloads opened, sent, credited in steps and in bulk, raised, ended and
// reset at random, under SETTINGS that move the window, with the guard's own
// timer: whatever happens, no download is left that nobody looks at again,
// and a PING goes if and only if its ACK carries credit.
func TestFlowGuardRandomWalk(t *testing.T) {
	seeds := uint64(100)
	if testing.Short() || raceEnabled {
		seeds = 15
	}
	var steps, given int
	for seed := range seeds {
		for _, sendWindow := range []int64{flowServerSendWindow, 1 << 20, 0} {
			inBubble(t, func(t *testing.T) {
				defer func() {
					if t.Failed() {
						t.Logf("seed %d, send window %d", seed, sendWindow)
					}
				}()
				n, g := guardRandomWalk(t, rand.New(rand.NewPCG(seed, uint64(sendWindow))), sendWindow)
				steps, given = steps+n, given+g
			})
			if t.Failed() {
				return
			}
		}
	}
	t.Logf("%d steps, %d of them with credit from the guard", steps, given)
	if given == 0 {
		t.Fatal("the guard never had anything to do")
	}
}

func guardRandomWalk(t *testing.T, r *rand.Rand, sendWindow int64) (steps, given int) {
	windows := []uint32{32 << 10, 128 << 10, 1 << 20, 4 << 20, 6 << 20, 16 << 20}
	h := newFlowHarnessWindow(t, sendWindow)
	t.Cleanup(func() { h.c.Close() })
	h.track()
	h.fromClient(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: windows[r.IntN(len(windows))]})
		if n := r.IntN(6); n > 0 {
			fr.WriteWindowUpdate(0, uint32(n)*(6<<20))
		}
	})
	receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) {
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6 << 20})
	}), 0)
	next := uint32(1)
	var open []uint32
	forget := func(i int) { open = slices.Delete(open, i, i+1) }
	for steps = range 150 {
		if len(open) == 0 || len(open) < 24 && r.IntN(6) == 0 {
			// Its request goes on, as a stream-up POST: the stream outlives
			// the response.
			h.fromClient(func(fr *http2.Framer) {
				fr.WriteHeaders(http2.HeadersFrameParam{StreamID: next, BlockFragment: []byte{0x82}, EndHeaders: true, EndStream: r.IntN(2) == 0})
			})
			open = append(open, next)
			next += 2
		}
		i := r.IntN(len(open))
		id := open[i]
		var unread, conn int64
		h.locked(func(c *flowConn) {
			if s := c.streams[id]; s != nil {
				unread = s.downSent - s.down.returned
			}
			conn = h2InitWindow + c.downConnWindow
		})
		switch r.IntN(14) {
		case 0, 1, 2, 3:
			// The server sends, most often all it may.
			n := min(h.toServer.streams[id], conn)
			if r.IntN(4) == 0 {
				n = min(n, r.Int64N(64<<10))
			}
			sendOn(t, h, id, n)
		case 4, 5:
			for range 1 + r.IntN(6) {
				if n := min(unread, 4<<10); n > 0 {
					creditOn(h, id, n)
					creditOn(h, 0, n)
					unread -= n
				}
			}
		case 6:
			if unread > 0 {
				n := 1 + r.Int64N(unread)
				creditOn(h, id, n)
				creditOn(h, 0, n)
			}
		case 7:
			creditOn(h, id, unread+1+r.Int64N(2<<20))
		case 8:
			if r.IntN(3) == 0 {
				h.fromClient(func(fr *http2.Framer) {
					fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: windows[r.IntN(len(windows))]})
				})
				if h.c.isBroken() {
					return // lowered under what the server was forwarded
				}
			}
		case 9:
			if r.IntN(3) == 0 {
				receiveAndAck(t, h, h.fromServer(func(fr *http2.Framer) { fr.WriteData(id, true, nil) }), 0)
				creditOn(h, id, max(unread, 1))
				forget(i)
			}
		case 10:
			if r.IntN(3) == 0 {
				h.fromClient(func(fr *http2.Framer) { fr.WriteRSTStream(id, http2.ErrCodeCancel) })
				forget(i)
			}
		default:
			before := h.forwarded()
			h.pass(t, time.Duration(r.Int64N(int64(8*time.Second))))
			if h.forwarded() > before {
				given++
			}
		}
		h.nobodyForgotten(t)
	}
	return steps, given
}
