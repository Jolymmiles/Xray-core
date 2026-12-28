package tun

import (
	"encoding/binary"
	"fmt"
	"math"
	mrand "math/rand/v2"
	gonet "net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// way is a tunnel with a system at its end that takes all it is sent, played in the time of synctest
type way struct {
	stack Stack
	conns chan gonet.Conn

	mu sync.Mutex
	// rate is what goes through in a second, in bytes, delay how long that takes in one direction,
	// queue how much of it can wait
	rate, queue float64
	delay       time.Duration
	// lose returns whether the n-th segment with a payload is lost, late how much later it comes
	lose func(n int) bool
	late func(n int) time.Duration

	// line is what is shared with the other connections that go the same way
	line *line
	// first is the number of the first byte, next that of the first byte that has not come, parts what came after it
	first, next uint32
	parts       [][2]uint32
	// end is the end of what was sent, sent and lost are how many segments were, twice how many came that had come before
	end               uint32
	sent, lost, twice int
	// at is when each segment was sent
	at  []time.Time
	fin bool
	// held is until when answers are held back, to come all at once
	held time.Time
	// window is how much the system takes, in units of 128 bytes, math.MaxUint16 if zero
	window uint16
	// plain is set if the system can only say up to where it has everything
	plain bool
}

// line is the queue of a way
type line struct {
	mu sync.Mutex
	// free is when all that waits has gone through
	free time.Time
}

var (
	waySystem = netip.MustParseAddrPort("10.0.0.1:1234")
	waySite   = netip.MustParseAddrPort("10.0.0.2:80")
)

const wayMSS = 1000

func newWay(t *testing.T, mbit float64, delay time.Duration, segments int) (*way, *tcpConn) {
	t.Helper()
	return newWayOptions(t, mbit, delay, segments, []byte{2, 4, wayMSS >> 8, wayMSS & 0xff, 4, 2, 3, 3, 7, 1, 1, 1})
}

func newWayOptions(t *testing.T, mbit float64, delay time.Duration, segments int, options []byte) (*way, *tcpConn) {
	w := &way{line: new(line), conns: make(chan gonet.Conn, 1), rate: mbit * 1e6 / 8, delay: delay, queue: float64(segments * wayMSS)}
	s, err := NewStack(t.Context(), StackOptions{Tun: w, MTU: 1500, Remote: true}, w)
	if err != nil {
		t.Fatal(err)
	}
	w.stack = s
	s.Input(w.segment(tcpSyn, 0, options))
	conn := (<-w.conns).(*tcpConn)
	w.plain = !conn.sack
	return w, conn
}

// HandleConnection implements ConnectionHandler
func (w *way) HandleConnection(conn gonet.Conn, _ net.Destination) { w.conns <- conn }

func (w *way) Start() error                      { return nil }
func (w *way) Close() error                      { return nil }
func (w *way) Name() (string, error)             { return "way", nil }
func (w *way) Index() (int, error)               { return 1, nil }
func (w *way) ReadPacket([]byte) ([]byte, error) { return nil, gonet.ErrClosed }

// segment is one of the system
func (w *way) segment(flags byte, ack uint32, options []byte) []byte {
	var b [ipv4HeaderSize + tcpHeaderSize + 40]byte
	n := putIPHeader(b[:], protoTCP, waySystem.Addr(), waySite.Addr())
	h := b[n : n+tcpHeaderSize+len(options)]
	binary.BigEndian.PutUint16(h, waySystem.Port())
	binary.BigEndian.PutUint16(h[2:], waySite.Port())
	seq := uint32(1000)
	if flags&tcpSyn == 0 {
		seq++
	}
	binary.BigEndian.PutUint32(h[4:], seq)
	binary.BigEndian.PutUint32(h[8:], ack)
	h[12], h[13] = byte(len(h)/4)<<4, flags
	window := w.window
	if window == 0 {
		window = math.MaxUint16
	}
	binary.BigEndian.PutUint16(h[14:], window)
	copy(h[tcpHeaderSize:], options)
	setIPLength(b[:n], n+len(h))
	binary.BigEndian.PutUint16(h[16:], transportChecksum(b[:n], protoTCP, h, nil))
	return b[:n+len(h)]
}

// WritePacket takes a segment of the stack
func (w *way) WritePacket(header, payload []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	h := header[ipv4HeaderSize:]
	seq, flags, size := binary.BigEndian.Uint32(h[4:]), h[13], uint32(len(payload))
	if flags&tcpSyn != 0 {
		w.first, w.next, w.end = seq+1, seq+1, seq+1
		time.AfterFunc(2*w.delay, func() { w.stack.Input(w.segment(tcpAck, seq+1, nil)) })
		return nil
	}
	if flags&tcpFin != 0 {
		size++
	}
	if size == 0 || flags&tcpRst != 0 {
		return nil
	}
	now, n := time.Now(), w.sent
	w.sent++
	w.at = append(w.at, now)
	if int32(seq+size-w.end) > 0 {
		w.end = seq + size
	}
	w.line.mu.Lock()
	defer w.line.mu.Unlock()
	if w.line.free.Before(now) {
		w.line.free = now
	}
	if w.line.free.Sub(now).Seconds()*w.rate > w.queue || w.lose != nil && w.lose(n) {
		w.lost++
		return nil
	}
	w.line.free = w.line.free.Add(time.Duration(float64(size) / w.rate * float64(time.Second)))
	d := w.line.free.Sub(now) + w.delay
	if w.late != nil {
		d += w.late(n)
	}
	time.AfterFunc(d, func() { w.came(seq, seq+size, flags&tcpFin != 0) })
	return nil
}

// came is called when a segment has come. The answer to it takes delay
func (w *way) came(start, end uint32, fin bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.fin = w.fin || fin
	if int32(end-w.next) <= 0 || slices.ContainsFunc(w.parts, func(p [2]uint32) bool {
		return int32(start-p[0]) >= 0 && int32(end-p[1]) <= 0
	}) {
		w.twice++
	}
	w.parts = append(w.parts, [2]uint32{start, end})
	slices.SortFunc(w.parts, func(a, b [2]uint32) int { return int(int32(a[0] - b[0])) })
	parts := w.parts[:0:0]
	for _, p := range w.parts {
		switch last := len(parts) - 1; {
		case int32(p[0]-w.next) <= 0:
			if int32(p[1]-w.next) > 0 {
				w.next = p[1]
			}
		case last >= 0 && int32(p[0]-parts[last][1]) <= 0:
			if int32(p[1]-parts[last][1]) > 0 {
				parts[last][1] = p[1]
			}
		default:
			parts = append(parts, p)
		}
	}
	w.parts = parts
	// the part with what came last goes first
	options := []byte{1, 1, 5, 2}
	add := func(p [2]uint32) {
		if len(options) < 36 {
			options = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(options, p[0]), p[1])
			options[3] += 8
		}
	}
	for _, recent := range []bool{true, false} {
		for _, p := range parts {
			if (int32(start-p[0]) >= 0 && int32(end-p[1]) <= 0) == recent {
				add(p)
			}
		}
	}
	if len(parts) == 0 || w.plain {
		options = nil
	}
	answer := w.segment(tcpAck, w.next, options)
	time.AfterFunc(w.delay+max(time.Until(w.held), 0), func() { w.stack.Input(answer) })
}

// send writes size bytes and returns how long it took until all of them had come
func (w *way) send(t *testing.T, c *tcpConn, size int) time.Duration {
	t.Helper()
	start := time.Now()
	w.mu.Lock()
	end := w.end + uint32(size)
	w.mu.Unlock()
	for left := size; left > 0; {
		n := min(left, buf.Size)
		if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, n))); err != nil {
			t.Fatal(err)
		}
		left -= n
	}
	for {
		w.mu.Lock()
		next := w.next
		w.mu.Unlock()
		if int32(next-end) >= 0 {
			return time.Since(start)
		}
		if time.Since(start) > 10*time.Minute {
			t.Fatal("only ", next-w.first, " bytes have come")
		}
		time.Sleep(time.Millisecond)
	}
}

// A tunnel that loses a segment now and then is as fast as before, and one with a short queue is filled without
// losing much there. Another segment that comes late is not sent again.
func TestBBRThroughput(t *testing.T) {
	for _, test := range []struct {
		name  string
		mbit  float64
		delay time.Duration
		queue int
		lose  func(n int) bool
		late  func(n int) time.Duration
		// least is the least part of mbit that 20 MB get, lost and twice the most of what is sent that is lost, and that
		// comes though it had come before
		least, lost, twice float64
	}{
		{"nothing lost", 100, 20 * time.Millisecond, 1000, nil, nil, 0.8, 0, 0},
		{"one of 300 lost", 100, 20 * time.Millisecond, 1000, func(n int) bool { return n%300 == 299 }, nil, 0.7, 0.004, 0.001},
		{"one of 100 lost", 100, 20 * time.Millisecond, 1000, func(n int) bool { return n%100 == 99 }, nil, 0.6, 0.011, 0.001},
		// 250 segments fit the way and 30 wait. Every 8 round trips a quarter more is tried, of which 32 are lost: 1.6%.
		// At the start up to 2.885 times as much as fits is sent once, of which 440 are: 2.2% of 20 MB
		{"one of 100 lost by chance", 100, 20 * time.Millisecond, 1000, func() func(int) bool {
			r := mrand.New(mrand.NewPCG(1, 2))
			return func(int) bool { return r.IntN(100) == 0 }
		}(), nil, 0.6, 0.015, 0.001},
		{"short queue", 50, 20 * time.Millisecond, 30, nil, nil, 0.8, 0.045, 0.001},
		{"lost and overtaken", 100, 20 * time.Millisecond, 1000, func(n int) bool { return n%300 == 299 }, func(n int) time.Duration {
			if n%5 == 4 {
				return 170 * time.Microsecond
			}
			return 0
		}, 0.7, 0.004, 0.001},
		{"short round trip", 200, time.Millisecond, 100, nil, nil, 0.8, 0.03, 0.001},
		{"two overtake one", 100, 20 * time.Millisecond, 1000, nil, func(n int) time.Duration {
			if n%50 == 49 {
				return 170 * time.Microsecond
			}
			return 0
		}, 0.8, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, test.mbit, test.delay, test.queue)
				w.lose, w.late = test.lose, test.late
				d := w.send(t, c, 20e6)
				got := 20e6 * 8 / 1e6 / d.Seconds()
				w.mu.Lock()
				lost, twice := float64(w.lost)/float64(w.sent), float64(w.twice)/float64(w.sent)
				w.mu.Unlock()
				t.Logf("%.0f of %.0f Mbit/s, %.2f%% lost, %.2f%% came twice", got, test.mbit, lost*100, twice*100)
				if got < test.least*test.mbit || lost > test.lost || twice > test.twice {
					t.Error("too slow, or too much was sent again")
				}
				w.finish(t, c)
			})
		})
	}
}

// finish closes the connection and lets everything that waits for it end
func (w *way) finish(t *testing.T, c *tcpConn) {
	t.Helper()
	c.Close()
	time.Sleep(time.Minute)
	w.mu.Lock()
	if !w.fin {
		t.Error("the system did not get the end")
	}
	w.mu.Unlock()
	w.stack.Close()
	synctest.Wait()
}

// What is lost at the end of what is sent is sent again as soon as nothing else can say that it is lost
func TestBBRLastSegments(t *testing.T) {
	for _, test := range []struct {
		name       string
		segments   int
		close      bool
		lost, last int
	}{
		{"first of three", 3, false, 0, 0},
		{"first of three and the end", 3, true, 0, 0},
		{"first two of four", 4, false, 0, 1},
		{"middle of ten", 10, false, 7, 8},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 100, 20*time.Millisecond, 1000)
				time.Sleep(100 * time.Millisecond)
				w.lose = func(n int) bool { return n >= test.lost && n <= test.last }
				if test.close {
					go func() {
						time.Sleep(time.Microsecond)
						c.Close()
					}()
				}
				// the way there, back, and there again
				if d := w.send(t, c, test.segments*wayMSS); d > 65*time.Millisecond {
					t.Error("all of it had come after ", d)
				}
				w.finish(t, c)
			})
		})
	}
}

// What a connection may send at once does not all go at once, and what it has sent before never makes it wait for long
func TestBBRPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.send(t, c, 20e6)
		busiest := func(at []time.Time) (most int) {
			for i, j := 0, 0; j < len(at); j++ {
				for at[j].Sub(at[i]) >= time.Millisecond {
					i++
				}
				most = max(most, j-i+1)
			}
			return
		}
		// 100 Mbit/s are 12.5 segments in a millisecond, three times as many while it is not known what the way takes,
		// and what was not sent in one can be sent in the next
		w.mu.Lock()
		if most := busiest(w.at); most > 80 {
			t.Error(most, " segments in a millisecond")
		}
		if most := busiest(w.at[len(w.at)/2:]); most > 35 {
			t.Error(most, " segments in a millisecond when it is known what the way takes")
		}
		w.mu.Unlock()
		w.finish(t, c)

		// many small writes over a short round trip, and then a long one
		w, c = newWay(t, 1000, 100*time.Microsecond, 1000)
		for range 5000 {
			w.send(t, c, 200)
		}
		w.mu.Lock()
		w.delay = 100 * time.Millisecond
		w.mu.Unlock()
		for range 5 {
			if d := w.send(t, c, 200); d > 150*time.Millisecond {
				t.Fatal("200 bytes came after ", d)
			}
		}
		w.finish(t, c)
	})
}

// A way that takes less than before gets less, one that takes more gets more, and one that was away is used again
func TestBBRWayChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 200)
		set := func(mbit float64, lose func(int) bool) {
			w.mu.Lock()
			w.rate, w.lose = mbit*1e6/8, lose
			w.mu.Unlock()
		}
		w.send(t, c, 10e6)
		set(10, nil)
		if got := 5e6 * 8 / 1e6 / w.send(t, c, 5e6).Seconds(); got < 6 {
			t.Errorf("%.1f of 10 Mbit/s", got)
		}
		set(100, nil)
		// that takes 4 s when it is sent as fast at once. More is tried after 3 s at most, and what is sent then grows by a
		// quarter every round trip or two: ten times as much is after another second
		if d := w.send(t, c, 50e6); d > 9*time.Second {
			t.Error("50 MB took ", d, " when the way was fast again")
		} else {
			t.Log("50 MB took ", d, " when the way was fast again")
		}
		away := time.Now().Add(5 * time.Second)
		set(100, func(int) bool { return time.Now().Before(away) })
		if d := w.send(t, c, 1e6); d > 9*time.Second {
			t.Error("1 MB came ", d-5*time.Second, " after the way was back")
		}
		w.finish(t, c)
	})
}

// A system without SACK only says up to where it has everything, and then much at once. That is not a faster way
func TestBBRWithoutSACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWayOptions(t, 20, 20*time.Millisecond, 1000, []byte{2, 4, wayMSS >> 8, wayMSS & 0xff, 3, 3, 7, 1})
		w.lose = func(n int) bool { return n%500 == 499 }
		if got := 20e6 * 8 / 1e6 / w.send(t, c, 20e6).Seconds(); got < 10 {
			t.Errorf("%.1f of 20 Mbit/s", got)
		} else {
			t.Logf("%.1f of 20 Mbit/s", got)
		}
		c.mu.Lock()
		if got := c.bbr.rate * 8 / 1e6; got > 20*bbrUpGain {
			t.Errorf("a way of 20 Mbit/s is taken for one of %.1f", got)
		}
		c.mu.Unlock()
		w.finish(t, c)
	})
}

// What is lost, sent again and lost once more took long to come, but that is not how long an answer takes
func TestBBRRoundTripWithLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// what waits for the way takes 4 ms more at most
		w, c := newWay(t, 200, 2*time.Millisecond, 100)
		r := mrand.New(mrand.NewPCG(1, 2))
		w.lose = func(int) bool { return r.IntN(10) == 0 }
		longest := time.Duration(0)
		for range 200 {
			w.send(t, c, 1e5)
			c.mu.Lock()
			longest = max(longest, c.srtt)
			c.mu.Unlock()
		}
		if longest > 4400*time.Microsecond {
			t.Error("an answer is thought to take ", longest)
		} else {
			t.Log("an answer is thought to take ", longest)
		}
		w.finish(t, c)
	})
}

// What is late when something that was lost has come at last is not lost as well
func TestBBRLateAfterLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.lose = func(n int) bool { return n == 0 }
		w.late = func(n int) time.Duration {
			if n == 5 {
				return 50 * time.Millisecond
			}
			return 0
		}
		w.send(t, c, 6*wayMSS)
		w.finish(t, c)
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.twice != 0 {
			t.Error(w.twice, " segments came twice")
		}
	})
}

// When a way becomes slower that has a queue which holds all that is sent, the queue does not stay long
func TestBBRWaySlower(t *testing.T) {
	for _, mbit := range []float64{20, 70} {
		t.Run(fmt.Sprint(mbit, " Mbit/s"), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 100, 20*time.Millisecond, 10000)
				w.send(t, c, 20e6)
				w.mu.Lock()
				w.rate = mbit * 1e6 / 8
				w.mu.Unlock()
				// the highest rate of before counts until more was tried twice, which is after 6 s at most
				w.send(t, c, int(8*w.rate))
				c.mu.Lock()
				srtt, rate := c.srtt, c.bbr.rate*8/1e6
				c.mu.Unlock()
				if srtt > 80*time.Millisecond || rate > mbit*1.3 {
					t.Error(mbit, " Mbit/s are thought to be ", rate, ", and an answer takes ", srtt)
				}
				w.finish(t, c)
			})
		})
	}
}

// Answers that are held back and then come at once do not make the way faster
func TestBBRAnswersAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 20, 20*time.Millisecond, 1000)
		w.send(t, c, 5e6)
		highest := 0.0
		for range 20 {
			time.AfterFunc(100*time.Millisecond, func() {
				w.mu.Lock()
				defer w.mu.Unlock()
				w.held = time.Now().Add(30 * time.Millisecond)
			})
			w.send(t, c, 5e5)
			c.mu.Lock()
			highest = max(highest, c.bbr.rate*8/1e6)
			c.mu.Unlock()
		}
		if highest > 20*bbrUpGain {
			t.Error("20 Mbit/s are thought to be ", highest)
		} else {
			t.Log("20 Mbit/s are thought to be ", highest)
		}
		w.finish(t, c)
	})
}

// What was not used for longer than the shortest round trip counts is as fast as before at once: the queue has emptied,
// so the round trip needs not be looked for
func TestBBRAfterPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.send(t, c, 20e6)
		for range 3 {
			before := w.send(t, c, 1e6)
			time.Sleep(15 * time.Second)
			// a bit slower than the shortest, as most are
			w.mu.Lock()
			w.delay += 100 * time.Microsecond
			w.mu.Unlock()
			if d := w.send(t, c, 1e6); d > before*11/10 {
				t.Error("1 MB took ", d, " after a pause, and ", before, " before")
			}
		}
		w.finish(t, c)
	})
}

// A system that takes little for a while does not say that the way takes no more
func TestBBRSystemSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		before := w.send(t, c, 20e6)
		w.mu.Lock()
		w.window = 200
		w.mu.Unlock()
		w.send(t, c, 5e6)
		w.mu.Lock()
		w.window = 0
		w.mu.Unlock()
		if d := w.send(t, c, 20e6); d > before*5/4 {
			t.Error("20 MB took ", d, " when the system took more again, and ", before, " before")
		} else {
			t.Log("20 MB took ", d, " when the system took more again, and ", before, " before")
		}
		w.finish(t, c)
	})
}

// What is small comes in a few round trips, also when the site sends a bit before that, which says nothing about the way
func TestBBRShort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.send(t, c, 200)
		w.send(t, c, 200)
		// 32 segments, 64, 128 and the rest, half a round trip for the last of them to come and what it takes to send them
		if d := w.send(t, c, 3e5); d > 180*time.Millisecond {
			t.Error("300 KB took ", d)
		} else {
			t.Log("300 KB took ", d)
		}
		w.finish(t, c)
		c.mu.Lock()
		defer c.mu.Unlock()
		if n := cap(c.bbr.flying); n > bbrKept {
			t.Error("room is kept for ", n)
		}
	})
}

// A site that has little to send for a while says nothing about the way
func TestBBRLittleToSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.send(t, c, 10e6)
		// 4 Mbit/s for more than the rounds that the highest rate counts for
		for range 500 {
			if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 5000))); err != nil {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if d := w.send(t, c, 1e6); d > 200*time.Millisecond {
			t.Error("1 MB took ", d)
		}
		w.finish(t, c)
	})
}

// When others fill a long queue, a round trip takes much longer than the shortest did. That is no reason to send less
func TestBBRQueueOfOthers(t *testing.T) {
	for _, test := range []struct {
		after time.Duration
		// least is the least that 40 MB get, in Mbit/s. In the first one it is not known yet what the way takes when that
		// happens. The rest is found a quarter more every 8 round trips
		least float64
	}{{200 * time.Millisecond, 11}, {300 * time.Millisecond, 14}, {400 * time.Millisecond, 14}, {5 * time.Second, 14}} {
		t.Run(test.after.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 20, 20*time.Millisecond, 1000)
				time.AfterFunc(test.after, func() {
					w.mu.Lock()
					w.delay = 200 * time.Millisecond
					w.mu.Unlock()
				})
				// for longer than the shortest round trip counts
				if got := 40e6 * 8 / 1e6 / w.send(t, c, 40e6).Seconds(); got < test.least {
					t.Errorf("%.1f of 20 Mbit/s", got)
				} else {
					t.Logf("%.1f of 20 Mbit/s", got)
				}
				c.mu.Lock()
				if c.bbr.rtt < 400*time.Millisecond {
					t.Error("the shortest round trip is still ", c.bbr.rtt)
				}
				c.mu.Unlock()
				w.finish(t, c)
			})
		})
	}
}

// When others that fill a long queue take less, what they leave is found
func TestBBRQueueOfOthersGrows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 5, 20*time.Millisecond, 1000)
		w.send(t, c, 1e6)
		w.mu.Lock()
		w.delay = 100 * time.Millisecond
		w.mu.Unlock()
		w.send(t, c, 5e5)
		w.mu.Lock()
		w.rate *= 4
		w.mu.Unlock()
		// 10 MB take 4 s when they are sent as fast at once. A quarter more every 8 round trips of 200 ms is four times as
		// much after 10 s
		if d := w.send(t, c, 10e6); d > 11800*time.Millisecond {
			t.Error("10 MB took ", d)
		} else {
			t.Log("10 MB took ", d)
		}
		w.finish(t, c)
	})
}

// Between the system and a tun on the same machine nothing changes
func TestBBROnlyThroughTunnels(t *testing.T) {
	l := newLink()
	for _, remote := range []bool{false, true} {
		s, err := NewStack(t.Context(), StackOptions{Tun: l, MTU: testMTU, Remote: remote}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := newTCPConn(s.(*stack), flow{src: waySystem, dst: waySite})
		if (c.bbr != nil) != remote {
			t.Error("remote ", remote, ": bbr ", c.bbr)
		}
	}
}

// Connections that share a way with a short queue all get something of it, and do not lose much
func TestBBRSharedWay(t *testing.T) {
	for _, test := range []struct {
		mbit  float64
		conns int
		// lost is the most that is lost of what is sent, least how much of an equal part each gets at least
		lost, least float64
	}{{2, 1, 0.005, 0.8}, {2, 6, 0.1, 0.2}, {5, 6, 0.07, 0.3}, {10, 6, 0.06, 0.3}, {50, 6, 0.035, 0.3}, {10, 2, 0.035, 0.5}, {10, 1, 0.02, 0.9}} {
		t.Run(fmt.Sprint(test.mbit, " Mbit/s for ", test.conns), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				shared := new(line)
				ways, conns := make([]*way, test.conns), make([]*tcpConn, test.conns)
				var wg sync.WaitGroup
				const seconds = 40
				got := make([]float64, test.conns)
				for i := range ways {
					ways[i], conns[i] = newWay(t, test.mbit, 20*time.Millisecond, 60)
					ways[i].mu.Lock()
					ways[i].line = shared
					ways[i].mu.Unlock()
				}
				for i, c := range conns {
					wg.Go(func() {
						for start := time.Now(); time.Since(start) < seconds*time.Second; {
							if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, buf.Size))); err != nil {
								t.Error(err)
								return
							}
						}
						w := ways[i]
						w.mu.Lock()
						got[i] = float64(w.next-w.first) * 8 / seconds / 1e6
						w.mu.Unlock()
					})
				}
				wg.Wait()
				sent, lost, twice := 0, 0, 0
				for i, w := range ways {
					w.finish(t, conns[i])
					w.mu.Lock()
					sent, lost, twice = sent+w.sent, lost+w.lost, twice+w.twice
					w.mu.Unlock()
				}
				part := float64(lost) / float64(sent)
				t.Logf("%.2f Mbit/s, %.1f%% lost, %.2f%% twice", got, part*100, float64(twice)/float64(sent)*100)
				if part > test.lost || slices.Min(got) < test.least*test.mbit/float64(test.conns) {
					t.Error("too much lost, or too little for one of them")
				}
			})
		})
	}
}

// answering is a tun whose system has everything as soon as it is sent
type answering struct {
	*way
	end uint32
}

// WritePacket takes a segment of the stack
func (a *answering) WritePacket(header, payload []byte) error {
	h := header[ipv4HeaderSize:]
	a.end = binary.BigEndian.Uint32(h[4:]) + uint32(len(payload))
	if h[13]&tcpSyn != 0 {
		a.end++
	}
	return nil
}

// BenchmarkTCPWrite sends 8 KB and takes the answer to it, in a tun and in a tunnel. It is what the stack takes, without
// anything to wait for
func BenchmarkTCPWrite(b *testing.B) {
	for _, remote := range []bool{false, true} {
		b.Run(fmt.Sprint("tunnel=", remote), func(b *testing.B) {
			a := &answering{way: &way{conns: make(chan gonet.Conn, 1)}}
			s, err := NewStack(b.Context(), StackOptions{Tun: a, MTU: 1500, Remote: remote}, a)
			if err != nil {
				b.Fatal(err)
			}
			s.Input(a.segment(tcpSyn, 0, []byte{2, 4, wayMSS >> 8, wayMSS & 0xff, 4, 2, 3, 3, 7, 1, 1, 1}))
			s.Input(a.segment(tcpAck, a.end, nil))
			conn := (<-a.conns).(*tcpConn)
			defer conn.Close()
			b.SetBytes(buf.Size)
			b.ReportAllocs()
			for b.Loop() {
				mb := buf.MultiBuffer{buf.New()}
				mb[0].Extend(buf.Size)
				if err := conn.WriteMultiBuffer(mb); err != nil {
					b.Fatal(err)
				}
				s.Input(a.segment(tcpAck, a.end, nil))
			}
		})
	}
}
