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
	"sync/atomic"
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
	// system is what sends, waySystem if not set
	system netip.AddrPort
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
	system := w.system
	if !system.IsValid() {
		system = waySystem
	}
	n := putIPHeader(b[:], protoTCP, system.Addr(), waySite.Addr())
	h := b[n : n+tcpHeaderSize+len(options)]
	binary.BigEndian.PutUint16(h, system.Port())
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

// busiest is the most of what was sent at these times in a millisecond
func busiest(at []time.Time) (most int) {
	for i, j := 0, 0; j < len(at); j++ {
		for at[j].Sub(at[i]) >= time.Millisecond {
			i++
		}
		most = max(most, j-i+1)
	}
	return
}

// What a connection may send at once does not all go at once, and what it has sent before never makes it wait for long
func TestBBRPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.send(t, c, 20e6)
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

// A system without SACK does not say what has arrived past what is lost, so what is sent to it is held back as without
// a tunnel
func TestBBRWithoutSACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWayOptions(t, 20, 20*time.Millisecond, 1000, []byte{2, 4, wayMSS >> 8, wayMSS & 0xff, 3, 3, 7, 1})
		if c.bbr != nil || c.cwnd != tcpStart*wayMSS {
			t.Error("it is sent by what is not known")
		}
		w.lose = func(n int) bool { return n%500 == 499 }
		w.send(t, c, 5e6)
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
		// it is never thought to be faster than what is sent, which is that much faster while more is tried, and what can
		// go at once on top of that: 25.6 Mbit/s at most in 4000 runs, and over 25 in 8 of them
		if highest > 20*bbrUpGain*1.05 {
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
	for _, segments := range []int{4, 25} {
		t.Run(fmt.Sprint(segments, " segments"), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 100, 20*time.Millisecond, 1000)
				before := w.send(t, c, 20e6)
				w.mu.Lock()
				w.window = uint16(segments*wayMSS/128 + 1)
				w.mu.Unlock()
				w.send(t, c, segments*2e5)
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
		})
	}
}

// When nothing arrives anymore after something was lost, the connection ends, and until then little is sent
func TestBBRWayGone(t *testing.T) {
	for _, closed := range []bool{false, true} {
		t.Run(fmt.Sprint("closed=", closed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 100, 5*time.Millisecond, 1000)
				w.send(t, c, 1e6)
				w.mu.Lock()
				first := w.sent
				w.lose = func(n int) bool { return n == first || n > first+20 }
				w.mu.Unlock()
				start := time.Now()
				if closed {
					if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 1e5))); err != nil {
						t.Fatal(err)
					}
					c.Close()
				} else {
					late := time.AfterFunc(2*time.Duration(tcpGiveUpTicks)*tcpTick, func() {
						t.Error("it still writes")
						c.mu.Lock()
						defer c.mu.Unlock()
						c.abort(errTCPTimeout)
					})
					for c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 1e5))) == nil {
					}
					late.Stop()
				}
				for {
					c.mu.Lock()
					err := c.err
					c.mu.Unlock()
					if err != nil {
						break
					}
					if time.Since(start) > 2*time.Duration(tcpGiveUpTicks)*tcpTick {
						t.Error("it is still there")
						break
					}
					time.Sleep(time.Second)
				}
				c.mu.Lock()
				if timer := c.bbr.timer; timer != nil && timer.Stop() || c.bbr.again != nil {
					t.Error("something would still be sent again")
				}
				c.mu.Unlock()
				w.mu.Lock()
				if n := w.sent - first; n > 1000 {
					t.Error(n, " segments were sent")
				}
				w.mu.Unlock()
				w.stack.Close()
				synctest.Wait()
			})
		})
	}
}

// What is lost twice is sent once more as soon as an answer had the time to come, also when nothing else arrives by then
func TestBBRLostTwiceAtTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.send(t, c, 1e6)
		w.mu.Lock()
		first := w.sent
		// the sixth, and the first that is sent after all of them
		again, start := false, time.Now()
		w.lose = func(n int) bool {
			if n == first+5 {
				return true
			}
			lost := !again && time.Since(start) > 30*time.Millisecond
			again = again || lost
			return lost
		}
		w.mu.Unlock()
		// 20 ms until the first time is known to be lost, two times 40 ms and a bit for the answers
		if d := w.send(t, c, 20*wayMSS); d > 150*time.Millisecond {
			t.Error("it took ", d)
		} else {
			t.Log("it took ", d)
		}
		w.finish(t, c)
	})
}

// A system that is gone is sent as little as without a tunnel: only what the timer sends, less and less often
func TestBBRSystemGone(t *testing.T) {
	for _, delay := range []time.Duration{5 * time.Millisecond, 20 * time.Millisecond, 100 * time.Millisecond} {
		t.Run(delay.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 100, delay, 1000)
				w.send(t, c, 1e6)
				w.mu.Lock()
				first := w.sent
				w.lose = func(int) bool { return true }
				w.mu.Unlock()
				if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 5000))); err != nil {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Minute)
				c.mu.Lock()
				if c.err == nil {
					t.Error("the connection is still there")
				}
				c.mu.Unlock()
				w.mu.Lock()
				if n := w.sent - first; n > 66 {
					t.Error(n, " segments were sent")
				}
				w.mu.Unlock()
				w.stack.Close()
				synctest.Wait()
			})
		})
	}
}

// What is lost before a round trip was timed is sent again only when an answer had the time to come
func TestBBRNothingTimed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 100*time.Millisecond, 1000)
		c.mu.Lock()
		// as when the answer to its first segment was sent twice
		c.srtt, c.rttvar, c.timedAt = 0, 0, time.Now()
		c.timed = c.sndUna
		c.mu.Unlock()
		w.lose = func(n int) bool { return n == 0 }
		w.send(t, c, 1e4)
		w.mu.Lock()
		if w.sent > 12 {
			t.Error(w.sent, " segments were sent for 10")
		}
		w.mu.Unlock()
		w.finish(t, c)
	})
}

// What is lost at once is not sent again at once
func TestBBRManyLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.send(t, c, 20e6)
		w.mu.Lock()
		first := w.sent
		// 250 segments fit the way
		w.lose = func(n int) bool { return n >= first+100 && n < first+500 && n%50 != 49 }
		w.mu.Unlock()
		w.send(t, c, 2e6)
		w.mu.Lock()
		if most := busiest(w.at[first:]); most > 35 {
			t.Error(most, " segments in a millisecond")
		}
		w.mu.Unlock()
		w.finish(t, c)
	})
}

// Neither is what was sent again, when the first answer after a while says that all of it had the time to arrive
func TestBBRManyLostAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.send(t, c, 5e6)
		w.mu.Lock()
		w.lose = func(int) bool { return true }
		w.mu.Unlock()
		if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 2e5))); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		c.mu.Lock()
		c.recovering, c.recover, c.lost, c.resent = true, c.sndNxt, c.sndNxt, c.sndNxt
		c.bbr.deliveredAt = now.Sub(tcpStarted)
		for seq := c.sndUna; int32(c.sndNxt-seq) > 0; seq += wayMSS {
			c.bbr.again = append(c.bbr.again, sentAgain{start: seq, end: min(seq+wayMSS, c.sndNxt), at: now.Add(-time.Second)})
		}
		w.mu.Lock()
		before := w.sent
		w.mu.Unlock()
		c.bbr.resend(c, now)
		w.mu.Lock()
		if n := w.sent - before; n == 0 || n > 35 {
			t.Error(n, " segments were sent again at once")
		}
		w.lose = nil
		w.mu.Unlock()
		c.mu.Unlock()
		w.finish(t, c)
	})
}

// What is lost soon after nothing has arrived for long is not waited for as long as that has taken
func TestBBRLostAfterAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.send(t, c, 5e6)
		away := time.Now()
		w.mu.Lock()
		w.lose = func(int) bool {
			d := time.Since(away)
			return d < 40*time.Second
		}
		w.mu.Unlock()
		written := make(chan error, 1)
		go func() { written <- c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 5e6))) }()
		// a write that waits for what does not come ends with the connection
		late := time.AfterFunc(2*time.Minute, func() {
			t.Error("not all of it has come")
			c.mu.Lock()
			defer c.mu.Unlock()
			c.abort(errTCPTimeout)
		})
		for {
			time.Sleep(time.Millisecond)
			w.mu.Lock()
			if int32(w.next-w.first) > 5e6 {
				break
			}
			w.mu.Unlock()
			select {
			case err := <-written:
				t.Fatal("it was written before the way was back: ", err)
			default:
			}
		}
		// it has just come through, and is lost once more
		back := time.Now()
		w.lose = func(int) bool { return time.Since(back) < 100*time.Millisecond }
		end := w.first + 10e6
		w.mu.Unlock()
		if err := <-written; err != nil {
			t.Fatal(err)
		}
		for came := false; !came && !t.Failed(); time.Sleep(time.Millisecond) {
			w.mu.Lock()
			came = int32(w.next-end) >= 0
			w.mu.Unlock()
		}
		late.Stop()
		if d := time.Since(back); d > 5*time.Second {
			t.Error("the rest came after ", d)
		}
		w.finish(t, c)
	})
}

// A site that needs some time for every piece does not hold back what waits longer than that to be sent: then it is known
// how fast the way is, and startup ends before it loses anything
func TestBBRPiecesFasterThanWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 20, 20*time.Millisecond, 1000)
		for range 500 {
			if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, buf.Size))); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Millisecond)
		}
		c.mu.Lock()
		if !c.bbr.filled || c.bbr.limited != 0 {
			t.Error("the way does not count as full")
		}
		c.mu.Unlock()
		w.finish(t, c)
	})
}

// Once it is known again how long the way is, what is lost is not waited for longer than that takes
func TestBBRTimedAgain(t *testing.T) {
	b := &bbr{patience: 3}
	if b.timed(time.Millisecond, true, time.Now()); b.patience == 0 {
		t.Error("it is forgotten while nothing else has come")
	}
	if b.timed(time.Millisecond, false, time.Now()); b.patience != 0 {
		t.Error("it waits ", b.patience, " times twice as long")
	}
}

// It is never sent slower than what can always be on the way
func TestBBRLeastPace(t *testing.T) {
	c := &tcpConn{mss: wayMSS, srtt: 200 * time.Millisecond}
	b := &bbr{state: bbrDown, rate: 10}
	if got := b.pacing(c); got < bbrLeast*wayMSS/0.2-1 {
		t.Error(got, " bytes in a second")
	}
}

// What the system held back is not counted together with what it did not
func TestBBRHeldBackAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &tcpConn{stack: new(stack), mss: wayMSS, cwnd: 1e6, sndWnd: 1e6}
		b := new(bbr)
		now := time.Now()
		c.sndNxt = 1000
		b.sent(c, 1000, now)
		c.sndNxt, c.sndWnd = 2000, 2500
		b.sent(c, 1000, now)
		if len(b.flying) != 2 || b.flying[0].limited || !b.flying[1].limited {
			t.Error(b.flying)
		}
	})
}

// When too much is lost though not more was tried, it is sent as fast as it arrives, but not less than bbrBeta of what
// was sent before at once
func TestBBRSlower(t *testing.T) {
	for _, test := range []struct {
		name         string
		state        int
		tried        bool
		lost         uint64
		best         float64
		slowed, less float64
	}{
		{"a tenth lost", bbrCruise, false, 50000, 9e6, 9e6, 450000},
		{"half lost", bbrCruise, false, 250000, 5e6, 7e6, 450000},
		{"a hundredth lost", bbrCruise, false, 5000, 9e6, 0, 0},
		{"more was tried", bbrDown, true, 50000, 9e6, 0, 0},
		{"others are asked for room", bbrRefill, false, 50000, 9e6, 0, 0},
	} {
		c := &tcpConn{mss: wayMSS, cwnd: 500000}
		b := &bbr{state: test.state, tried: test.tried, rate: 10e6, best: test.best, lost: test.lost, delivered: 450000}
		if b.slower(c); b.slowed != test.slowed || b.less != test.less {
			t.Error(test.name, ": ", b.slowed, " and ", b.less, ", and not ", test.slowed, " and ", test.less)
		}
	}
}

// More is tried after some seconds, but not after a few round trips only, and after many of them in any case
func TestBBRTriesMore(t *testing.T) {
	now := time.Now()
	for _, test := range []struct {
		rounds int
		after  time.Duration
		slowed float64
		want   int
	}{
		{bbrSlowed - 1, time.Minute, 0, bbrCruise},
		{bbrSlowed, 2 * bbrWait, 0, bbrRefill},
		{bbrRounds - 1, time.Second, 0, bbrCruise},
		{bbrRounds, time.Second, 0, bbrRefill},
		{bbrSlowed - 1, time.Second, 4e6, bbrCruise},
		{bbrSlowed, time.Second, 4e6, bbrRefill},
	} {
		c := &tcpConn{mss: wayMSS}
		b := &bbr{state: bbrCruise, rate: 5e6, slowed: test.slowed, rtt: 100 * time.Millisecond, rttAt: now, wait: bbrWait, round: test.rounds, phaseAt: now.Add(-test.after)}
		if b.next(c, 0, true, false, now); b.state != test.want {
			t.Error(test.rounds, " rounds in ", test.after, ": state ", b.state, ", and not ", test.want)
		}
	}
}

// The time for which little is on the way begins when that is so, and ends when something has arrived that was sent
// then. After that as much is on the way as before
func TestBBRProbeRTTBeginsAndEnds(t *testing.T) {
	now := time.Now()
	c := &tcpConn{mss: wayMSS, srtt: 100 * time.Millisecond, sndNxt: 300000}
	b := &bbr{state: bbrProbeRTT, rate: 5e6, rtt: 100 * time.Millisecond}
	if b.next(c, 0, true, false, now); !b.phaseAt.IsZero() {
		t.Error("it began while much was on the way")
	}
	c.sndUna = 50000
	if b.next(c, 0, true, false, now); !b.phaseAt.Equal(now.Add(bbrRTTProbe)) {
		t.Error("it did not begin when little was")
	}
	b.before = 500000
	// a round trip has passed in which nothing has arrived
	b.round++
	later := now.Add(2 * bbrRTTProbe)
	if b.next(c, 0, false, false, later); b.state != bbrProbeRTT || !b.rttAt.IsZero() {
		t.Error("it ended though nothing had arrived")
	}
	b.round--
	if b.next(c, wayMSS, false, false, later); b.state != bbrProbeRTT {
		t.Error("it ended before a round trip had passed")
	}
	b.round++
	if b.next(c, wayMSS, true, false, later); b.state == bbrProbeRTT || !b.rttAt.Equal(later) || c.cwnd != 500000 {
		t.Error("it did not end: state ", b.state, ", ", c.cwnd, " can be on the way")
	}
}

// What is lost is too much when it is more than a fiftieth by more than chance, and more than a few segments
func TestBBRTooMuchLost(t *testing.T) {
	for _, test := range []struct {
		lost, arrived int
		much          bool
	}{
		{2, 20, false}, // in one round trip a few are never too many
		{3, 20, true},
		{13, 400, false}, // 8 are expected, and 13.7 are not by chance
		{14, 400, true},
		{52, 2000, false},
		{53, 2000, true},
	} {
		c := &tcpConn{mss: wayMSS}
		if much := muchLost(c, uint64(test.lost*wayMSS), float64(test.arrived*wayMSS)); much != test.much {
			t.Error(test.lost, " of ", test.arrived, " are too much: ", much)
		}
	}
	c := &tcpConn{mss: wayMSS}
	if b := (&bbr{lost: bbrCountedFew * wayMSS, delivered: 20 * wayMSS}); b.tooMuch(c) {
		t.Error("a few that were counted for long are too much")
	}
	if b := (&bbr{lost: (bbrCountedFew + 1) * wayMSS, delivered: 20 * wayMSS}); !b.tooMuch(c) || b.countedLost != b.lost {
		t.Error("more than a few are not too much, or are counted again")
	}
}

// No more is on the way than has arrived in a round trip in which too much was lost
func TestBBRLessOnTheWay(t *testing.T) {
	c := &tcpConn{mss: wayMSS, cwnd: 200000, window: 1 << 20, srtt: 40 * time.Millisecond}
	b := &bbr{state: bbrCruise, rate: 5e6, rtt: 40 * time.Millisecond, less: 70000}
	if b.window(c, 0); c.cwnd != 70000 {
		t.Error(c.cwnd, " can be on the way")
	}
}

// Rates are measured anew after a timeout: how long that was says nothing about the way
func TestBBRMeasuresAnewAfterTimeout(t *testing.T) {
	now := time.Now()
	b := &bbr{firstAt: 1, deliveredAt: 1, lost: 50000, delivered: 900000}
	if b.anew(now); b.firstAt != now.Sub(tcpStarted) || b.deliveredAt != b.firstAt {
		t.Error("the time without an answer counts")
	}
	if b.countedLost != b.lost || b.countedArrived != b.delivered {
		t.Error("what was lost before counts")
	}
}

// After an outage on a long way all that was on it is sent again, over many round trips. That is no new loss, and
// does not make the way slower or narrower
func TestBBRAwayOnLongWay(t *testing.T) {
	for i := range 5 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 100, 100*time.Millisecond, 1000)
				w.send(t, c, 20e6+i*1e6)
				const away = time.Second
				back := time.Now().Add(away)
				w.mu.Lock()
				w.lose = func(int) bool { return time.Now().Before(back) }
				w.mu.Unlock()
				// 1.6 s at best, 4 s with 1 MB on the way
				if d := w.send(t, c, 20e6) - away; d > 8*time.Second {
					t.Error("20 MB took ", d, " more than the outage")
				} else {
					t.Log("20 MB took ", d, " more than the outage")
				}
				w.finish(t, c)
			})
		})
	}
}

// The system may drop what it has said it has past something that is missing (RFC 2018, 8). What comes again then has
// arrived as well as anything
func TestBBRSystemDropsWhatItHad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const delay = 100 * time.Millisecond
		w, c := newWay(t, 100, delay, 2000)
		w.send(t, c, 20e6)
		w.mu.Lock()
		hole := w.sent
		w.lose = func(n int) bool { return n == hole }
		w.mu.Unlock()
		dropped := make(chan int, 1)
		go func() {
			// before what is missing comes again
			time.Sleep(5 * delay / 2)
			w.mu.Lock()
			defer w.mu.Unlock()
			dropped <- len(w.parts)
			w.parts = nil
			back := time.Now().Add(time.Second)
			w.lose = func(int) bool { return time.Now().Before(back) }
		}()
		if d := w.send(t, c, 5e6); d > 8*time.Second {
			t.Error("5 MB took ", d)
		} else {
			t.Log("5 MB took ", d)
		}
		if <-dropped == 0 {
			t.Error("nothing was dropped")
		}
		w.finish(t, c)
	})
}

// narrowed is a way that no large segment goes through
type narrowed struct {
	*way
	sent atomic.Int32
}

func (n *narrowed) WritePacket(header, payload []byte) error {
	if len(payload) > 500 {
		n.sent.Add(1)
		return nil
	}
	return n.way.WritePacket(header, payload)
}

// tooSmall is a way that packets of more than mtu bytes do not fit from some time on, which its first router says
type tooSmall struct {
	*way
	mtu  int
	from time.Time
	said atomic.Int32
}

func (w *tooSmall) WritePacket(header, payload []byte) error {
	if len(header)+len(payload) <= w.mtu || time.Now().Before(w.from) {
		return w.way.WritePacket(header, payload)
	}
	w.said.Add(1)
	message := tooLarge(header, w.mtu)
	binary.BigEndian.PutUint16(message[2:], checksum(sum(message, 0)))
	var b [ipv4HeaderSize]byte
	n := putIPHeader(b[:], protoICMPv4, waySystem.Addr(), waySite.Addr())
	setIPLength(b[:n], n+len(message))
	time.AfterFunc(time.Millisecond, func() { w.stack.Input(append(b[:n:n], message...)) })
	return nil
}

// What is sent again in smaller segments did not get lost because too much was sent, so it does not become slower
func TestBBRSegmentsTooLarge(t *testing.T) {
	const size = 40e6
	for _, from := range []time.Duration{0, 130 * time.Millisecond, 2 * time.Second} {
		t.Run(from.String(), func(t *testing.T) {
			took := func(mtu int) (d time.Duration) {
				synctest.Test(t, func(t *testing.T) {
					w, c := newWay(t, 100, 20*time.Millisecond, 1000)
					small := &tooSmall{way: w, mtu: mtu, from: time.Now().Add(from)}
					c.mu.Lock()
					c.stack.tun = small
					c.mu.Unlock()
					d = w.send(t, c, size)
					c.mu.Lock()
					if mtu < wayMSS && (small.said.Load() == 0 || c.mss >= wayMSS) {
						t.Error("all segments did fit")
					}
					if mtu < wayMSS && w.lost == 0 && c.bbr.lost != 0 {
						t.Error(c.bbr.lost, " bytes count as lost")
					}
					c.mu.Unlock()
					w.stack.Close()
				})
				return d
			}
			before, after := took(1500), took(900)
			t.Log(before, " and with segments that become smaller ", after)
			if after > before+before/20+250*time.Millisecond {
				t.Error("it took ", after, " instead of ", before)
			}
		})
	}
}

// A segment that never comes, while small ones after it do, is sent less and less often, and ends the connection when
// that would have ended it without them
func TestBBRSegmentThatNeverComes(t *testing.T) {
	for _, delay := range []time.Duration{500 * time.Microsecond, 20 * time.Millisecond} {
		t.Run(delay.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 100, delay, 1000)
				w.send(t, c, 1e6)
				n := &narrowed{way: w}
				c.mu.Lock()
				c.stack.tun = n
				c.mu.Unlock()
				start := time.Now()
				err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, wayMSS)))
				for err == nil && time.Since(start) < 20*time.Minute {
					time.Sleep(30 * time.Millisecond)
					err = c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 20)))
				}
				if d := time.Since(start); err == nil || d > 5*time.Minute || n.sent.Load() > 800 {
					t.Error("it was sent ", n.sent.Load(), " times in ", d, ", and then: ", err)
				} else {
					t.Log("it was sent ", n.sent.Load(), " times in ", d)
				}
				w.stack.Close()
				time.Sleep(time.Minute)
			})
		})
	}
}

// A connection that waits for something to send keeps nothing of what was sent again
func TestBBRForgetsWhatHasArrived(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.lose = func(n int) bool { return n%10 == 9 }
		w.send(t, c, 5e6)
		time.Sleep(time.Minute)
		c.mu.Lock()
		if n := cap(c.bbr.again); n != 0 || c.sndUna != c.sndNxt {
			t.Error("there is room for ", n, " segments that were sent again")
		}
		c.mu.Unlock()
		w.finish(t, c)
	})
}

// What can be on the way is kept from before the shortest round trip is looked for, unless a timeout comes in between
func TestBBRProbeRTTKeepsTheWindow(t *testing.T) {
	now := time.Now()
	c := &tcpConn{mss: wayMSS, srtt: 100 * time.Millisecond, cwnd: 500000, window: 1 << 20}
	b := &bbr{state: bbrCruise, rate: 5e6, rtt: 100 * time.Millisecond, rttAt: now.Add(-bbrRTTWindow - 1), phaseAt: now, wait: bbrWait}
	if b.next(c, 0, false, false, now); b.state != bbrProbeRTT || b.before != 500000 {
		t.Error("state ", b.state, ", ", b.before, " is kept")
	}
	if b.anew(now); b.before != 0 {
		t.Error("the window from before a timeout is kept")
	}
}

// What arrives of what was sent before little was on the way does not end the look for the shortest round trip
func TestBBRProbeRTTLastsARoundTrip(t *testing.T) {
	now := time.Now()
	c := &tcpConn{mss: wayMSS, srtt: 400 * time.Millisecond, cwnd: 10000, window: 1 << 20, sndNxt: 3000}
	b := &bbr{state: bbrProbeRTT, filled: true, rate: 1e6, rtt: 40 * time.Millisecond, roundAt: now.Add(-500 * time.Millisecond), round: 1, delivered: 3000, acked: 3000, had: 3000}
	b.next(c, 0, false, false, now)
	c.sndUna = 1000
	if b.arrived(c, 1000, now.Add(bbrRTTProbe+1)); b.state != bbrProbeRTT {
		t.Error("it ended before a round trip had passed")
	}
	// what has arrived since may have been sent again, which only the time tells
	c.sndUna = 2000
	if b.arrived(c, 1000, now.Add(601*time.Millisecond)); b.state == bbrProbeRTT {
		t.Error("it did not end")
	}
}

// What is lost of what was sent since a timeout, also of what was sent again, says that the way has become narrower
func TestBBRNarrowAfterAway(t *testing.T) {
	var took []time.Duration
	for _, before := range []int{2e6, 5e6, 10e6, 15e6, 20e6} {
		synctest.Test(t, func(t *testing.T) {
			w, c := newWay(t, 100, 20*time.Millisecond, 1500)
			w.send(t, c, before)
			const away = time.Second
			back := time.Now().Add(away)
			after := 0
			w.mu.Lock()
			w.rate, w.queue = 10e6/8, 30*wayMSS
			w.lose = func(int) bool {
				if time.Now().Before(back) {
					after = w.lost + 1
					return true
				}
				return false
			}
			w.mu.Unlock()
			d := w.send(t, c, 3e6) - away
			took = append(took, d)
			w.mu.Lock()
			// up to 2000, as the way is thought to be fast at first. If nothing that is sent again counts it is about 4000
			// mostly
			lost := w.lost - after
			t.Log(before, " bytes before: ", lost, " segments were lost in ", d)
			if lost > 2500 {
				t.Error("too many were lost")
			}
			w.mu.Unlock()
			w.finish(t, c)
		})
	}
	// now and then what was lost several times is waited for, for a second or two
	if slices.Sort(took); took[len(took)/2] > 5500*time.Millisecond {
		t.Error("too slow: ", took)
	}
}

// The timer of the connection starts anew when the segment that is waited for is sent again, but not for ever
func TestBBRRepeatHoldsTheTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.lose = func(int) bool { return true }
		if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 4*wayMSS))); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		for _, test := range []struct {
			segment            uint32
			times, retransmits int
			stalled            int
		}{{0, 0, 0, 0}, {0, bbrTries - 1, 0, 0}, {0, bbrTries, 0, 2}, {0, 0, 1, 2}, {1, 0, 0, 2}} {
			c.stalled, c.retransmits = 2, test.retransmits
			at := c.sndUna + test.segment*wayMSS
			if c.bbr.repeat(c, at, at+wayMSS, test.times, time.Now()); int(c.stalled) != test.stalled {
				t.Error(test, ": ", c.stalled)
			}
		}
		c.retransmits = 0
		c.mu.Unlock()
		w.stack.Close()
	})
}

// Only the first repetition of what was sent before a timeout says nothing about the way of now
func TestBBRCountsLossesAfterTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.lose = func(int) bool { return true }
		if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 4*wayMSS))); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		b, start := c.bbr, c.sndUna
		c.recover = start + 2*wayMSS
		for _, test := range []struct {
			name    string
			repairs bool
			segment uint32
			times   int
			lost    uint64
		}{
			{"no timeout", false, 0, 0, wayMSS},
			{"sent before the timeout", true, 0, 0, 0},
			{"sent again after the timeout", true, 0, 1, wayMSS},
			{"the last before the timeout", true, 1, 0, 0},
			{"sent after the timeout", true, 2, 0, wayMSS},
		} {
			b.repairs, b.lost = test.repairs, 0
			at := start + test.segment*wayMSS
			if b.repeat(c, at, at+wayMSS, test.times, time.Now()); b.lost != test.lost {
				t.Error(test.name, ": ", b.lost, " bytes count as lost")
			}
		}
		c.mu.Unlock()
		w.stack.Close()
	})
}

// A segment can begin before the end of what was too large and end after it. Only what is after it is lost
func TestBBRCountsLossesAfterTooLarge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		defer w.stack.Close()
		send := func(n int) {
			if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, n))); err != nil {
				t.Fatal(err)
			}
		}
		send(2000)
		first := w.first
		c.shrink(first, 900) // segments of 860
		send(1720)
		w.stack.Input(w.segment(tcpAck, first+860, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{1, 1, 5, 10}, first+2860), first+3720)))
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.resent != first+2860 || c.bbr.lost != 860 {
			t.Error(c.bbr.lost, " bytes count as lost of what was sent again up to ", c.resent-first)
		}
	})
}

// What waits to be sent again when segments become smaller is not sent before the first of those is acknowledged
func TestBBRTooLargeWhileSendingAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		defer w.stack.Close()
		w.lose = func(int) bool { return true }
		if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 8000))); err != nil {
			t.Fatal(err)
		}
		w.stack.Input(w.segment(tcpAck, w.first, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{1, 1, 5, 10}, w.first+4000), w.first+8000)))
		c.mu.Lock()
		waits := c.bbr.timer != nil
		c.mu.Unlock()
		if !waits {
			t.Fatal("nothing waits to be sent again")
		}
		sent := func() int {
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.sent
		}
		before := sent()
		c.shrink(w.first, 900)
		time.Sleep(10 * time.Millisecond)
		if n := sent() - before; n != 1 {
			t.Error(n, " segments were sent before an answer")
		}
		// and the others follow when there is one
		w.stack.Input(w.segment(tcpAck, w.first+860, nil))
		time.Sleep(10 * time.Millisecond)
		if n := sent() - before; n < 4 {
			t.Error("only ", n, " segments were sent after an answer")
		}
	})
}

// What was sent again and is past the end of recovery is forgotten when it has arrived, though no recovery ends then
func TestBBRForgetsWhatHasArrivedLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		w.lose = func(int) bool { return true }
		send := func(n int) {
			if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, n))); err != nil {
				t.Fatal(err)
			}
		}
		// ack is what is acknowledged, and that the system has from start to end past that
		ack := func(una, start, end uint32) {
			options := []byte(nil)
			if end != 0 {
				options = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte{1, 1, 5, 10}, w.first+start), w.first+end)
			}
			w.stack.Input(w.segment(tcpAck, w.first+una, options))
		}
		send(4000)
		ack(0, 1000, 4000)
		send(2000)
		ack(0, 5000, 6000)
		send(1000)
		ack(4000, 5000, 6000)
		ack(7000, 0, 0)
		c.mu.Lock()
		if n := len(c.bbr.again); c.sndUna != c.sndNxt || n != 0 {
			t.Error(c.sndNxt-c.sndUna, " bytes are on the way, ", n, " segments are waited for")
		}
		c.mu.Unlock()
		w.stack.Close()
	})
}

// Some room below what was too much is left to others, except while more is tried
func TestBBRRoom(t *testing.T) {
	for state, want := range map[int]uint32{bbrDown: 85000, bbrCruise: 85000, bbrRefill: 100000, bbrUp: 100000} {
		c := &tcpConn{mss: wayMSS, cwnd: 200000, window: 1 << 20, srtt: 40 * time.Millisecond}
		b := &bbr{state: state, rate: 5e6, rtt: 40 * time.Millisecond, most: 100000}
		if b.window(c, 0); c.cwnd != want {
			t.Error("state ", state, ": ", c.cwnd, " can be on the way, and not ", want)
		}
	}
}

// When nothing has arrived for a while from the start on, that does not make the way slow for longer, and what is sent
// again while it is does not fill a narrow one
func TestBBRAwayAtStart(t *testing.T) {
	for _, test := range []struct {
		mbit  float64
		delay time.Duration
		away  time.Duration
		size  int
		most  time.Duration
	}{
		{50, 20 * time.Millisecond, 10 * time.Second, 5e6, 3 * time.Second},
		{50, 20 * time.Millisecond, 25 * time.Second, 5e6, 4 * time.Second},
		{50, 300 * time.Millisecond, 10 * time.Second, 5e6, 60 * time.Second},
		{0.3, 2 * time.Millisecond, time.Second, 3e5, 12 * time.Second},
		{2, 200 * time.Microsecond, time.Second, 3e5, 5 * time.Second},
	} {
		t.Run(fmt.Sprint(test.mbit, " Mbit/s ", test.delay, " away ", test.away), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, test.mbit, test.delay, 2000)
				back := time.Now().Add(test.away)
				w.lose = func(int) bool { return time.Now().Before(back) }
				d := w.send(t, c, test.size) - test.away
				w.mu.Lock()
				if d > test.most || w.sent > 2*test.size/wayMSS {
					t.Error("it took ", d, " longer, and ", w.sent, " segments for ", test.size/wayMSS)
				} else {
					t.Log("it took ", d, " longer, and ", w.sent, " segments for ", test.size/wayMSS)
				}
				w.mu.Unlock()
				w.finish(t, c)
			})
		})
	}
}

// A site that has less to send than the way takes does not say how fast that is, however short its pauses are
func TestBBRSlowSite(t *testing.T) {
	for _, pause := range []time.Duration{time.Millisecond, 4 * time.Millisecond, 10 * time.Millisecond, 50 * time.Millisecond} {
		t.Run(pause.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 100, 20*time.Millisecond, 1000)
				w.send(t, c, 20e6)
				before := w.send(t, c, 5e6)
				// 4 Mbit/s
				for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(pause) {
					if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, int(pause.Seconds()*4e6/8)))); err != nil {
						t.Fatal(err)
					}
				}
				if d := w.send(t, c, 5e6); d > before*5/4 {
					t.Error("5 MB took ", d, ", and ", before, " before")
				}
				w.finish(t, c)
			})
		})
	}
}

// The shortest round trip is looked for while little is on the way, however late that is
func TestBBRProbeRTT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, c := newWay(t, 100, 20*time.Millisecond, 1000)
		var little time.Duration
		probes, was, most := 0, false, 0.0
		stop := make(chan struct{})
		go func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(time.Millisecond):
				}
				c.mu.Lock()
				is := c.bbr.state == bbrProbeRTT
				soon := c.bbr.state == bbrCruise && time.Since(c.bbr.rttAt) > bbrRTTWindow-w.delay/2
				if !is {
					most = 0
				}
				// the round trip is measured shorter while it lasts, and what is on the way follows only when some of it arrives
				most = max(most, c.bbr.takes()*c.srtt.Seconds()/2+wayMSS)
				low := float64(c.flight()) <= most
				c.mu.Unlock()
				if soon {
					// the answers to what is on the way then come late
					w.mu.Lock()
					w.held = time.Now().Add(300 * time.Millisecond)
					w.mu.Unlock()
				}
				switch {
				case is && !was:
					probes++
					little = 0
				case was && !is && little < bbrRTTProbe*3/4:
					t.Error("little was on the way for ", little)
				}
				if low {
					little += time.Millisecond
				}
				was = is
			}
		}()
		w.send(t, c, 300e6)
		close(stop)
		if probes == 0 {
			t.Error("it was not looked for")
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
		// happens. The rest is found a quarter more every 8 round trips. In the last one that is so as well if it happens
		// just after more was tried, when it is sent slower: 6 of 360 times it was 13 to 14.5 Mbit/s, and else over 16
		least float64
	}{{200 * time.Millisecond, 11}, {300 * time.Millisecond, 14}, {400 * time.Millisecond, 14}, {5 * time.Second, 12.5}} {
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
		c.synchronize(segment{options: []byte{4, 2}})
		if (c.bbr != nil) != remote {
			t.Error("remote ", remote, ": bbr ", c.bbr)
		}
	}
}

// Connections that share a way with a short queue all get something of it, and do not lose much
func TestBBRSharedWay(t *testing.T) {
	for _, test := range []struct {
		mbit         float64
		conns, queue int
		// lost is the most that is lost of what is sent, least how much of an equal part each gets at least
		lost, least float64
	}{
		{2, 1, 60, 0.005, 0.8},
		{2, 6, 60, 0.065, 0.2},
		{5, 6, 60, 0.025, 0.3},
		{5, 12, 60, 0.105, 0.2},
		{10, 6, 60, 0.015, 0.4},
		{50, 6, 60, 0.005, 0.4},
		{100, 6, 200, 0.0025, 0.3},
		{10, 2, 60, 0.015, 0.5},
		{10, 1, 60, 0.01, 0.9},
	} {
		t.Run(fmt.Sprint(test.mbit, " Mbit/s for ", test.conns), func(t *testing.T) {
			// how much is lost differs a lot from run to run when each has only a few on the way
			runs, part := 1, 0.0
			if test.conns > 2 {
				runs = test.conns/3 + 1
			}
			run := func(t *testing.T) {
				shared := new(line)
				ways, conns := make([]*way, test.conns), make([]*tcpConn, test.conns)
				var wg sync.WaitGroup
				const seconds = 40
				got := make([]float64, test.conns)
				for i := range ways {
					ways[i], conns[i] = newWay(t, test.mbit, 20*time.Millisecond, test.queue)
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
				part += float64(lost) / float64(sent) / float64(runs)
				t.Logf("%.2f Mbit/s, %.1f%% lost, %.2f%% twice", got, float64(lost)/float64(sent)*100, float64(twice)/float64(sent)*100)
				if slices.Min(got) < test.least*test.mbit/float64(test.conns) {
					t.Error("too little for one of them")
				}
			}
			for range runs {
				synctest.Test(t, run)
			}
			if part > test.lost {
				t.Error("too much lost: ", part)
			}
		})
	}
}

// Another TCP on the same way, which gives way to every loss, gets a part of it as well, also while the queue is too
// short for how BBR looks for more
func TestBBRBesideAnother(t *testing.T) {
	for _, test := range []struct {
		mbit  float64
		queue int
		// least is what the other one gets at least, both what they get together
		least, both float64
	}{{10, 60, 3, 9.5}, {50, 60, 11, 42}, {50, 170, 12, 47}, {100, 60, 15, 78}} {
		t.Run(fmt.Sprint(test.mbit, " Mbit/s, queue of ", test.queue), func(t *testing.T) {
			// one of them can be lucky for a while
			const runs, seconds = 2, 30
			var got [2]float64
			for range runs {
				synctest.Test(t, func(t *testing.T) {
					shared := new(line)
					var wg sync.WaitGroup
					for i := range got {
						w, c := newWay(t, test.mbit, 20*time.Millisecond, test.queue)
						w.mu.Lock()
						w.line = shared
						w.mu.Unlock()
						if i == 1 {
							c.mu.Lock()
							c.bbr, c.cwnd = nil, tcpStart*uint32(c.mss)
							c.mu.Unlock()
						}
						wg.Go(func() {
							for start := time.Now(); time.Since(start) < seconds*time.Second; {
								if err := c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, buf.Size))); err != nil {
									t.Error(err)
									return
								}
							}
							w.mu.Lock()
							got[i] += float64(w.next-w.first) * 8 / seconds / 1e6 / runs
							w.mu.Unlock()
							w.finish(t, c)
						})
					}
					wg.Wait()
				})
			}
			t.Logf("BBR %.1f Mbit/s, the other %.1f", got[0], got[1])
			if got[1] < test.least || got[0]+got[1] < test.both {
				t.Error("too little")
			}
		})
	}
}

// What is lost while the queue is full makes room for others, what is lost at any time does not
func TestBBRQueueFull(t *testing.T) {
	const ms = time.Millisecond
	for _, test := range []struct {
		name              string
		longest, shortest [2]time.Duration
		full, empty       bool
	}{
		{"long for a while", [2]time.Duration{60 * ms, 50 * ms}, [2]time.Duration{55 * ms, 51 * ms}, true, false},
		{"long only now", [2]time.Duration{60 * ms, 50 * ms}, [2]time.Duration{55 * ms, 41 * ms}, false, true},
		{"longer before", [2]time.Duration{50 * ms, 80 * ms}, [2]time.Duration{55 * ms, 55 * ms}, false, false},
		{"never long", [2]time.Duration{42 * ms, 42 * ms}, [2]time.Duration{42 * ms, 42 * ms}, false, true},
	} {
		c, b := &tcpConn{mss: 1000}, &bbr{rtt: 40 * ms, longest: test.longest, shortest: test.shortest}
		if b.queueFull() != test.full || b.queueEmpty() != test.empty {
			t.Error(test.name, ": full ", b.queueFull(), ", empty ", b.queueEmpty())
		}
		// the same when the SYN took less than data does
		b.rtt, b.low = 10*ms, 40*ms
		if b.queueFull() != test.full || b.queueEmpty() != test.empty {
			t.Error(test.name, ": after a fast SYN full ", b.queueFull(), ", empty ", b.queueEmpty())
		}
		b.rtt, b.low = 40*ms, 0
		lost := func(n int) bool {
			b.crowded = false
			for range n {
				b.lostNow(c, 1000)
			}
			return b.crowded
		}
		if lost(1) != test.full {
			t.Error(test.name, ": crowded ", b.crowded)
		}
		if (b.lostFull == 1) != test.full || (b.lostElse == 1) != test.empty {
			t.Error(test.name, ": lost with a full queue ", b.lostFull, ", else ", b.lostElse)
		}
		if b.tried = true; lost(1) {
			t.Error(test.name, ": crowded by what it tries itself")
		}
		if b.share = 10; lost(1) != test.full {
			t.Error(test.name, ": crowded with a share ", b.crowded)
		}
		if b.shareEnd = 1000; lost(1) {
			t.Error(test.name, ": crowded by what was sent before it had less")
		}
		b.shareEnd = 0
		b.cameFull, b.cameElse = 1000, 1000
		if b.lostElse = b.lostFull + 3; lost(3) {
			t.Error(test.name, ": crowded on a way that loses more at other times")
		}
		if !test.full {
			continue
		}
		// with more on the way it counts how much of what comes is lost, 10 of 1000 without a queue here
		for came, want := range map[float64]bool{500: true, 700: false} {
			b.rate, b.lostElse, b.cameElse, b.lostFull, b.cameFull = 10e6, 10, 1000, 11, came
			if lost(1) != want {
				t.Error(test.name, ": crowded ", !want, " when twelve of ", came, " are lost")
			}
		}
		// one that was lost without a queue counts, a part that is left of one does not
		for left, want := range map[float64]bool{1: false, 0.99: true} {
			b.rate, b.lostElse, b.cameElse, b.lostFull, b.cameFull = 5e6, left, 100, 14, 1000
			if lost(1) != want {
				t.Error(test.name, ": crowded ", !want, " with ", left, " left")
			}
		}
		// with 7 on the way it only counts what is more, with 8 also how much of what comes
		for rate, want := range map[float64]bool{175e3: true, 201e3: false} {
			b.rate, b.lostElse, b.cameElse, b.lostFull, b.cameFull = rate, 10, 1000, 11, 700
			if lost(1) != want {
				t.Error(test.name, ": crowded ", !want, " at ", rate)
			}
		}
		// most is lost without a queue, as by a client that takes only so many at once
		if b.lostElse, b.cameElse, b.lostFull, b.cameFull = 10, 1000, 9, 100; lost(1) {
			t.Error(test.name, ": crowded though less is lost that way")
		}
		// when too little is known of the way without a queue, 5 of 1000 can be lost at random, and 9.5 are not by chance
		for _, known := range []struct {
			rate, without, already float64
			want                   bool
		}{{10e6, 399, 8, false}, {10e6, 399, 9, true}, {10e6, 400, 0, true}, {6.39e6, 0, 0, true}, {6.41e6, 0, 0, false}} {
			b.rate, b.lostElse, b.cameElse, b.lostFull, b.cameFull = known.rate, 0, known.without, known.already, 1000
			if lost(1) != known.want {
				t.Error(test.name, ": crowded ", !known.want, " with ", known)
			}
		}
	}
}

// What comes is counted with the queue full and without one, but not in between
func TestBBRCame(t *testing.T) {
	const ms = time.Millisecond
	for shortest, want := range map[time.Duration][2]float64{41 * ms: {0, 5}, 46 * ms: {0, 0}, 55 * ms: {5, 0}} {
		now := time.Now()
		b := &bbr{rtt: 40 * ms, longest: [2]time.Duration{60 * ms}, shortest: [2]time.Duration{shortest, shortest}, shortestAt: now}
		b.came(&tcpConn{mss: 1000, srtt: 40 * ms}, 5000)
		if got := [2]float64{b.cameFull, b.cameElse}; got != want {
			t.Error("round trips of ", shortest, ": ", got, " and not ", want)
		}
	}
}

// What has arrived counts once, also when the segments that were sent at once are acknowledged one by one
func TestBBRCameTogether(t *testing.T) {
	const ms = time.Millisecond
	for _, group := range []int{1, 10} {
		now := time.Now()
		c := &tcpConn{stack: new(stack), mss: 1000, cwnd: 1 << 20, sndWnd: 1 << 20, window: 1 << 20, srtt: 40 * ms}
		b := &bbr{state: bbrCruise, rate: 1e6, rtt: 40 * ms, rttAt: now, low: 40 * ms, base: 40 * ms, roundAt: now, phaseAt: now, wait: 2 * time.Second}
		b.longest = [2]time.Duration{60 * ms, 60 * ms}
		b.shortest = b.longest
		for i := range 200 {
			c.sndNxt += 1000
			b.sent(c, 1000, now)
			if (i+1)%group == 0 {
				now = now.Add(time.Duration(group) * tcpPace)
			}
		}
		now = now.Add(60*ms - 200*tcpPace)
		for range 200 {
			c.sndUna += 1000
			b.arrived(c, 1000, now)
			now = now.Add(tcpPace)
		}
		if b.cameFull != 200 || b.cameElse != 0 {
			t.Error(group, " at once: ", b.cameFull, " came with a full queue, ", b.cameElse, " else")
		}
	}
}

// The shortest round trip of data is forgotten with the shortest of all, when the way has become longer
func TestBBRLowIsForgotten(t *testing.T) {
	const ms = time.Millisecond
	now := time.Now()
	b := &bbr{state: bbrProbeRTT, rtt: 40 * ms, low: 45 * ms, rttAt: now.Add(-time.Second)}
	if b.timed(39*ms, false, now); b.low != 45*ms {
		t.Error("a shorter one is no longer way: ", b.low)
	}
	b.rttAt = now.Add(-bbrRTTWindow - 1)
	if b.timed(80*ms, false, now); b.low != 0 || b.rtt != 80*ms {
		t.Error("the shortest are ", b.rtt, " and ", b.low)
	}
}

// What was lost at random long ago does not say for ever that a full queue loses nothing
func TestBBRLostLongAgo(t *testing.T) {
	const ms = time.Millisecond
	c, now := &tcpConn{mss: 1000, srtt: 60 * ms}, time.Now()
	b := &bbr{rtt: 40 * ms, low: 40 * ms, base: 40 * ms, rate: 1e6, lostElse: 1, cameElse: 20}
	for i := range 3 {
		for j := range 1000 {
			now = now.Add(2 * ms)
			b.queued(c, 60*ms, now)
			b.came(c, 1000)
			if j%100 >= 95 {
				b.lostNow(c, uint32((i*1000+j+1)*1000))
			}
		}
		if b.crowded {
			return
		}
		b.enter(bbrDown, now)
		b.tried = false
	}
	t.Error("a full queue that loses one of 20 is none after three times")
}

// Startup waits while the round trips of data are longer than the shortest, and goes on when they are not anymore
func TestBBRStartupQueue(t *testing.T) {
	const ms = time.Millisecond
	c := &tcpConn{mss: 1000, srtt: 40 * ms, cwnd: 1 << 20, window: 1 << 20}
	b := &bbr{rate: 5e6, rtt: 40 * ms, base: 45 * ms}
	for _, test := range []struct {
		shortest    time.Duration
		trying      bool
		paced, cwnd float64
	}{
		{47 * ms, false, bbrStartupGain, bbrStartupGain},
		{49 * ms, false, 1, bbrCwnd},
		{49 * ms, true, 1, bbrCwnd},
		{46 * ms, true, bbrTryGain, bbrStartupGain},
		{46 * ms, false, bbrStartupGain, bbrStartupGain},
	} {
		b.shortest[0], b.trying = test.shortest, test.trying
		if got := b.pacing(c) / b.rate; math.Abs(got-test.paced) > 0.01 {
			t.Error("round trips of ", test.shortest, ": sent ", got, " times as fast as it arrives")
		}
		c.cwnd = 1 << 20
		b.window(c, 0)
		if want := test.cwnd*b.fits() + 3*tcpPace.Seconds()*b.rate + 3000; math.Abs(float64(c.cwnd)-want) > 1 {
			t.Error("round trips of ", test.shortest, ": ", c.cwnd, " can be on the way, and not ", want)
		}
	}
}

// Data can take longer than the SYN did from the start, on a longer way or in the queue of another TCP. Startup has twice
// what fits that on the way then, or what it has for the round trip of the SYN if that is more
func TestBBRStartupLongerData(t *testing.T) {
	const ms = time.Millisecond
	for _, test := range []struct {
		low, shortest time.Duration
		// fits is how long a round trip has to be for what can be on the way to fit it once
		fits float64
	}{
		{40 * ms, 40 * ms, bbrStartupGain * 0.04},
		{45 * ms, 45 * ms, bbrStartupGain * 0.04},
		{80 * ms, 80 * ms, bbrCwnd * 0.08},
		{80 * ms, 90 * ms, bbrCwnd * 0.08},
	} {
		c := &tcpConn{mss: 1000, srtt: test.shortest, cwnd: 1 << 20, window: 1 << 20}
		b := &bbr{rate: 1e6, rtt: 40 * ms, low: test.low, base: test.low, shortest: [2]time.Duration{test.shortest}}
		b.window(c, 0)
		if want := (test.fits+3*tcpPace.Seconds())*b.rate + 3000; math.Abs(float64(c.cwnd)-want) > 1 {
			t.Error("data that takes ", test.low, ", now ", test.shortest, ": ", c.cwnd, " can be on the way, and not ", want)
		}
	}
}

// While startup waits for a queue it does not find out how much more the way takes. A tunnel over HTTP/2 is in a TCP that
// starts slowly itself, so there is a queue though the way is not full. When the round trips stay long, that is what is
// compared with from then on, and it is tried again
func TestBBRStartupHeld(t *testing.T) {
	const ms = time.Millisecond
	c := &tcpConn{stack: new(stack), mss: wayMSS, cwnd: 1 << 20, window: 1 << 20, sndWnd: 1 << 20, srtt: 60 * ms}
	b, now := &bbr{rtt: 40 * ms}, time.Now()
	b.rttAt = now
	round := func(roundTrip time.Duration, size uint32) {
		c.sndNxt += size
		b.sent(c, size, now)
		now = now.Add(roundTrip)
		c.sndUna = c.sndNxt
		b.arrived(c, size, now)
	}
	is := func(when string, state, held, flat int, trying bool) {
		t.Helper()
		if b.state != state || b.held != held || b.flat != flat || b.trying != trying {
			t.Fatal(when, ": state ", b.state, ", held for ", b.held, ", flat for ", b.flat, ", trying ", b.trying)
		}
	}
	round(50*ms, 100000) // 10 ms longer than the SYN
	is("the first", bbrStartup, 0, 0, false)
	round(60*ms, 100000)
	is("longer once", bbrStartup, 1, 0, false)
	round(60*ms, 200000)
	is("more comes even so", bbrStartup, 0, 0, false)
	for i := range bbrHeld - 1 {
		round(60*ms, 200000)
		is("longer", bbrStartup, i+1, 0, false)
	}
	round(60*ms, 200000)
	is("longer for too long", bbrStartup, 0, 1, true)
	round(60*ms, 400000)
	is("it takes more", bbrStartup, 0, 0, false)
	round(60*ms, 400000)
	round(60*ms, 400000)
	is("it takes no more", bbrStartup, 0, 2, false)
	round(60*ms, 400000)
	if !b.filled {
		t.Error("startup goes on though the way takes no more")
	}
}

// The round trips of a way vary, and those of data are longer than that of the SYN. That is no queue: neither has startup
// to wait for it, nor does what is lost at random then leave room for others
func TestBBRDelayVaries(t *testing.T) {
	const ms = time.Millisecond
	always := func(more time.Duration) func(float64) time.Duration {
		return func(float64) time.Duration { return more }
	}
	wave := func(most, period time.Duration) func(float64) time.Duration {
		return func(at float64) time.Duration {
			return time.Duration((1 - math.Cos(2*math.Pi*(at/period.Seconds()+0.2))) / 2 * float64(most))
		}
	}
	for _, test := range []struct {
		name  string
		size  int
		loss  float64
		late  func(at float64) time.Duration
		least float64
	}{
		{"3 ms longer", 3e6, 0, always(3 * ms), 50},
		{"8 ms longer", 3e6, 0, always(8 * ms), 45},
		{"up to 10 ms longer", 5e6, 0, wave(10*ms, 300*ms), 48},
		{"up to 20 ms longer", 20e6, 0, wave(20*ms, time.Second), 70},
		{"up to 20 ms longer, 0.3% lost", 50e6, 0.003, wave(20*ms, time.Second), 60},
		{"up to 20 ms longer, 1% lost", 50e6, 0.01, wave(20*ms, time.Second), 52},
		{"30 ms longer", 10e6, 0, always(30 * ms), 60},
		{"8 to 28 ms longer, 1% lost", 50e6, 0.01, func(at float64) time.Duration {
			return 8*ms + wave(20*ms, time.Second)(at)
		}, 52},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, c := newWay(t, 100, 20*ms, 1000)
				start, r := time.Now(), mrand.New(mrand.NewPCG(1, 2))
				w.mu.Lock()
				w.lose = func(int) bool { return r.Float64() < test.loss }
				w.late = func(int) time.Duration { return test.late(time.Since(start).Seconds()) }
				w.mu.Unlock()
				got := float64(test.size) * 8 / 1e6 / w.send(t, c, test.size).Seconds()
				t.Logf("%.1f Mbit/s", got)
				if got < test.least {
					t.Error("too slow")
				}
				w.finish(t, c)
			})
		})
	}
}

// Round trips that are mostly long, as those of mobile ways can be, do not make a full queue of what is lost at random
func TestBBRDelayJumps(t *testing.T) {
	const ms = time.Millisecond
	for _, test := range []struct {
		most, every time.Duration
		// like is how much a delay is like the one before
		like, loss float64
		// always is how much longer than that of the SYN the round trip of data is at least
		always time.Duration
	}{
		{30 * ms, 100 * ms, 0.7, 0.003, 0},
		{60 * ms, 500 * ms, 0.5, 0.003, 0},
		{20 * ms, 20 * ms, 0, 0.01, 0},
		{0, 100 * ms, 0, 0.01, 20 * ms},
	} {
		t.Run(fmt.Sprint(test.most, " every ", test.every, ", ", test.always, " always"), func(t *testing.T) {
			var got []float64
			for seed := range uint64(5) {
				synctest.Test(t, func(t *testing.T) {
					w, c := newWay(t, 100, 20*ms, 1000)
					r, start := mrand.New(mrand.NewPCG(seed, 0)), time.Now()
					more, next, last := r.Float64(), start, start
					w.mu.Lock()
					w.lose = func(int) bool { return r.Float64() < test.loss }
					w.late = func(int) time.Duration {
						for ; !w.line.free.Before(next); next = next.Add(test.every) {
							more = test.like*more + (1-test.like)*r.Float64()
						}
						// what is sent later comes later
						comes := w.line.free.Add(test.always + time.Duration(more*float64(test.most)))
						if !comes.After(last) {
							comes = last.Add(5 * time.Microsecond)
						}
						last = comes
						return comes.Sub(w.line.free)
					}
					w.mu.Unlock()
					got = append(got, 400/w.send(t, c, 50e6).Seconds())
					w.finish(t, c)
				})
			}
			t.Logf("%.0f Mbit/s", got)
			if slices.Sort(got); got[2] < 45 {
				t.Error("too slow")
			}
		})
	}
}

// A share is one of the way that it was taken on. When that becomes longer than its full queue was, more fits it
func TestBBRShareOfALongerWay(t *testing.T) {
	const runs = 3
	mean := time.Duration(0)
	for range runs {
		synctest.Test(t, func(t *testing.T) {
			w, c := newWay(t, 50, 20*time.Millisecond, 60)
			w.send(t, c, 20e6)
			w.mu.Lock()
			w.delay = 75 * time.Millisecond
			w.mu.Unlock()
			d := w.send(t, c, 30e6)
			t.Log("30 MB took ", d)
			mean += d / runs
			w.finish(t, c)
		})
	}
	if mean > 11500*time.Millisecond {
		t.Error("too slow: ", mean)
	}
}

// together is a tun with many systems, that never answer
type together struct {
	way
	// sent is up to where each of them was sent something, in bytes
	sent map[netip.AddrPort]int
	// firsts are the numbers of the first bytes
	firsts map[netip.AddrPort]uint32
}

// HandleConnection implements ConnectionHandler
func (w *together) HandleConnection(conn gonet.Conn, _ net.Destination) { w.conns <- conn }

// WritePacket takes a segment of the stack
func (w *together) WritePacket(header, payload []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	h := header[ipv4HeaderSize:]
	if h[13]&tcpSyn != 0 {
		to, _ := netip.AddrFromSlice(header[16:20])
		w.first = binary.BigEndian.Uint32(h[4:]) + 1
		w.firsts[netip.AddrPortFrom(to, binary.BigEndian.Uint16(h[2:]))] = w.first
	} else if len(payload) != 0 {
		to, _ := netip.AddrFromSlice(header[16:20])
		system := netip.AddrPortFrom(to, binary.BigEndian.Uint16(h[2:]))
		w.sent[system] = max(w.sent[system], int(binary.BigEndian.Uint32(h[4:])-w.firsts[system])+len(payload))
	}
	return nil
}

// Of the connections with a system that start at once only some start with much
func TestBBRStartsTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &together{way: way{conns: make(chan gonet.Conn, 1)}, sent: make(map[netip.AddrPort]int), firsts: make(map[netip.AddrPort]uint32)}
		s, err := NewStack(t.Context(), StackOptions{Tun: w, MTU: 1500, Remote: true}, w)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		// open lets a system ask for something, as over HTTP, and returns how many segments come at once
		open := func(ip string, port uint16) func() int {
			src := netip.AddrPortFrom(netip.MustParseAddr(ip), port)
			from := &way{system: src}
			s.Input(from.segment(tcpSyn, 0, []byte{2, 4, wayMSS >> 8, wayMSS & 0xff, 4, 2, 3, 3, 7, 1, 1, 1}))
			w.mu.Lock()
			first := w.first
			w.mu.Unlock()
			// what it asks for comes with more than one packet
			for range 3 {
				s.Input(from.segment(tcpAck, first, nil))
			}
			c := (<-w.conns).(*tcpConn)
			wg.Go(func() { _ = c.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, 1e5))) })
			synctest.Wait()
			return func() int {
				w.mu.Lock()
				defer w.mu.Unlock()
				return (w.sent[src] + wayMSS - 1) / wayMSS
			}
		}
		var sent []func() int
		for i := range 5 {
			sent = append(sent, open("10.0.0.1", uint16(1000+i)))
		}
		other := open("10.0.0.7", 1000)
		time.Sleep(90 * time.Millisecond)
		for i, sent := range sent {
			if want := map[bool]int{true: bbrStart, false: tcpStart}[i < bbrStarts]; sent() != want {
				t.Error("connection ", i, " starts with ", sent(), " segments and not ", want)
			}
		}
		if other() != bbrStart {
			t.Error("one with another system starts with ", other())
		}
		for i := range sent {
			src := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(1000+i))
			w.mu.Lock()
			end := w.firsts[src] + uint32(w.sent[src])
			w.mu.Unlock()
			s.Input((&way{system: src}).segment(tcpAck, end, nil))
		}
		later := open("10.0.0.1", 2000)
		time.Sleep(90 * time.Millisecond)
		if later() != bbrStart {
			t.Error("one after they were answered starts with ", later())
		}
		s.Close()
		wg.Wait()
		for i := range s.(*stack).starting {
			if n := s.(*stack).starting[i].Load(); n != 0 {
				t.Error("still counted: ", n)
			}
		}
	})
}

// How long the round trips are is known of a quarter of one, and how long they become of the last times more was tried
func TestBBRQueued(t *testing.T) {
	const ms = time.Millisecond
	c, now := &tcpConn{mss: 1000, srtt: 40 * ms}, time.Now()
	b := &bbr{lostFull: 4, lostElse: 2, cameFull: 80, cameElse: 60}
	for _, d := range []time.Duration{50, 45, 60} {
		b.queued(c, d*ms, now)
		now = now.Add(5 * ms)
	}
	if want := [2]time.Duration{45 * ms, 0}; b.shortest != want {
		t.Error("the shortest are ", b.shortest, " and not ", want)
	}
	if b.base != 45*ms || b.low != 45*ms {
		t.Error("the shortest of all is ", b.base, ", ", b.low)
	}
	b.queued(c, 55*ms, now)
	if want := [2]time.Duration{55 * ms, 45 * ms}; b.shortest != want {
		t.Error("the shortest are ", b.shortest, " and not ", want)
	}
	b.enter(bbrDown, now)
	b.queued(c, 58*ms, now)
	if want := [2]time.Duration{58 * ms, 60 * ms}; b.longest != want {
		t.Error("the longest are ", b.longest, " and not ", want)
	}
	if b.lostFull != 2 || b.lostElse != 1 {
		t.Error("lost with a full queue ", b.lostFull, ", else ", b.lostElse)
	}
	if b.cameFull != 40 || b.cameElse != 30 {
		t.Error("came with a full queue ", b.cameFull, ", else ", b.cameElse)
	}
}

// The share of a connection is as that of CUBIC: some less for each full queue, back in a while, and then more
func TestBBRShareComesBack(t *testing.T) {
	const ms = time.Millisecond
	c := &tcpConn{mss: 1000, srtt: 100 * ms, sndNxt: 5000}
	b := &bbr{rate: 10e6, rtt: 100 * ms, longest: [2]time.Duration{200 * ms}, shortest: [2]time.Duration{190 * ms, 190 * ms}}
	now := time.Now()
	is := func(want float64) {
		t.Helper()
		if math.Abs(b.share-want) > 0.01 {
			t.Fatal("the share is ", b.share, " and not ", want)
		}
	}
	after := func(d time.Duration, crowded bool) {
		now = now.Add(d)
		b.crowded = crowded
		b.sharing(c, 1000, now)
	}
	after(0, false)
	is(0)
	after(0, true)
	is(850)
	if b.shareEnd != c.sndNxt {
		t.Error("what was sent until ", b.shareEnd, " and not ", c.sndNxt, " is of the same queue")
	}
	// however much has arrived since, what is sent now is not
	for range 5 {
		c.sndNxt += 1 << 30
		c.sndUna = c.sndNxt
		after(0, false)
		b.lostNow(c, c.sndNxt+1000)
		if !b.crowded {
			t.Fatal("what was sent long after is taken for the same queue")
		}
	}
	b.lostFull = 0
	back := time.Duration(math.Cbrt(150/0.4) * float64(time.Second))
	after(back, false)
	is(1000)
	after(2*time.Second, false)
	is(1003.2)
	after(time.Second, true)
	is(850)
	after(time.Second, true) // before it was back
	is(850 * 0.85)
	if want := 850 * 0.925; math.Abs(b.shareWas-want) > 0.01 {
		t.Error("it comes back to ", b.shareWas, " and not to ", want)
	}
	// never less than a few, and as much more as a TCP that gives way to every loss has
	b.share = 1
	after(time.Second, true)
	is(bbrLeast)
	after(10*time.Second, false)
	b.share, b.shareWas, b.shareFrom, b.shareAt = 100, 1000, 100, now
	c.srtt, b.rate, b.shareRate = ms, 1e9, 1e9
	after(time.Second, false)
	is(100 + 3*0.15/1.85*1000)
	c.srtt, b.rate, b.shareRate = 100*ms, 10e6, 10e6
	// when it has more than it had and no queue is there, nobody else is
	b.share, b.shareWas, b.shareFrom = 500, 390, 390
	after(0, false)
	is(500)
	b.shortest = [2]time.Duration{100 * ms, 190 * ms}
	b.shareWas = 400
	after(0, false)
	is(500)
	b.shareWas = 390
	after(0, false)
	is(0)
	if b.shareWas != 0 {
		t.Error("the next one comes back to ", b.shareWas)
	}
	// or when much more arrives
	b.share, b.shareWas, b.shareFrom, b.shareRate, b.shareAt = 500, 500, 500, 30e6, now
	after(0, false) // the rate has become less since
	b.rate = 20e6
	after(0, false)
	is(500)
	b.rate, b.shortest[0] = 20.1e6, 190*ms
	after(0, false)
	is(500)
	b.shortest[0] = 100 * ms
	after(0, false)
	is(0)
	// or when it is much more than what is on the way
	b.shortest[0], b.rate = 190*ms, 1e5
	b.share, b.shareWas, b.shareFrom, b.shareAt = 41, 41, 41, now
	after(0, false)
	is(0)
}

// While it becomes faster, less was on the way when the last that has arrived was sent than has arrived since. The share is
// not taken of that
func TestBBRShareOfWhatArrives(t *testing.T) {
	now := time.Now()
	for arrives, want := range map[uint32]float64{200000: 0.85 * 200, 100000: 0.85 * 100} {
		c := &tcpConn{stack: new(stack), mss: wayMSS, cwnd: 1 << 20, window: 1 << 20, srtt: 40 * time.Millisecond}
		b := &bbr{sends: true, state: bbrCruise, crowded: true, rate: 5e6, rtt: 40 * time.Millisecond, rttAt: now}
		c.sndNxt = 100000
		b.sent(c, 100000, now)
		c.sndUna, c.sndNxt = arrives, 1e6
		if b.arrived(c, arrives, now.Add(40*time.Millisecond)); math.Abs(b.share-want) > 0.01 {
			t.Error("the share is ", b.share, " of ", arrives, " bytes and not ", want)
		}
	}
}

// The share bounds what is on the way
func TestBBRShareBounds(t *testing.T) {
	for share, want := range map[float64]uint32{0: 200000, 50: 50 * wayMSS, 4: 4 * wayMSS} {
		c := &tcpConn{mss: wayMSS, cwnd: 200000, window: 1 << 20, srtt: 40 * time.Millisecond}
		b := &bbr{state: bbrCruise, rate: 5e6, rtt: 40 * time.Millisecond, share: share}
		if b.window(c, 0); c.cwnd != want {
			t.Error("share ", share, ": ", c.cwnd, " can be on the way, and not ", want)
		}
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
