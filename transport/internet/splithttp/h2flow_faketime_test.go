package splithttp

import (
	"context"
	gotls "crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/http2/httpcommon"
)

// The XHTTP client's HTTP/2 stack and net/http's server over a connection in
// memory, inside a synctest bubble:
// the clock moves only once every goroutine waits, so a rate is what the
// windows and the round trip allow, to the byte, however loaded the machine
// that runs the test is.

// lagLink is one direction of such a connection. What is written arrives
// delay later, in order.
type lagLink struct {
	delay time.Duration

	mu     sync.Mutex
	change *sync.Cond
	queue  []lagParcel
	closed bool
	// tap sees every write as it is made.
	tap func(b []byte)
}

type lagParcel struct {
	b  []byte
	at time.Time
}

func newLagLink(delay time.Duration) *lagLink {
	l := &lagLink{delay: delay}
	l.change = sync.NewCond(&l.mu)
	return l
}

func (l *lagLink) write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return 0, net.ErrClosed
	}
	if l.tap != nil {
		l.tap(b)
	}
	l.queue = append(l.queue, lagParcel{append([]byte(nil), b...), time.Now().Add(l.delay)})
	l.change.Broadcast()
	return len(b), nil
}

func (l *lagLink) read(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		if len(l.queue) == 0 {
			if l.closed {
				return 0, io.EOF
			}
			l.change.Wait()
			continue
		}
		if wait := time.Until(l.queue[0].at); wait > 0 {
			l.mu.Unlock()
			time.Sleep(wait)
			l.mu.Lock()
			continue
		}
		n := copy(b, l.queue[0].b)
		if l.queue[0].b = l.queue[0].b[n:]; len(l.queue[0].b) == 0 {
			l.queue = l.queue[1:]
		}
		return n, nil
	}
}

func (l *lagLink) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	l.change.Broadcast()
}

// lagConn is one end of a connection of two lagLinks. It has no deadlines:
// neither stack sets one here.
type lagConn struct {
	in, out *lagLink
}

func (c *lagConn) Read(b []byte) (int, error)       { return c.in.read(b) }
func (c *lagConn) Write(b []byte) (int, error)      { return c.out.write(b) }
func (c *lagConn) Close() error                     { c.in.close(); c.out.close(); return nil }
func (c *lagConn) LocalAddr() net.Addr              { return lagAddr{} }
func (c *lagConn) RemoteAddr() net.Addr             { return lagAddr{} }
func (c *lagConn) SetDeadline(time.Time) error      { return nil }
func (c *lagConn) SetReadDeadline(time.Time) error  { return nil }
func (c *lagConn) SetWriteDeadline(time.Time) error { return nil }

type lagAddr struct{}

func (lagAddr) Network() string { return "lag" }
func (lagAddr) String() string  { return "lag" }

// oneConnListener hands its one connection to the server.
type oneConnListener struct {
	conns chan net.Conn
	once  sync.Once
	done  chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *oneConnListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *oneConnListener) Addr() net.Addr { return lagAddr{} }

// lagStand is a server and a client over one lagConn.
type lagStand struct {
	client *http.Client
	// server and local are the governors at the two ends, nil where that end
	// is stock.
	server, local *flowConn
	// toClient and toServer see what each end wrote.
	toClient, toServer *lagLink
}

type lagSetup struct {
	rtt time.Duration
	// up and down govern the server where they are enabled, sendWindow is its
	// limit on what the client holds.
	up, down   flowLimit
	sendWindow int64
	// governed governs the client.
	governed bool
	// goClient has the client's stack credit as Go's does, every few KiB
	// read, where the XHTTP client's credits as Chromium does, once about
	// half of its window is read.
	goClient bool
	// browser is whose stack the client's is instead, Chromium's if not set.
	browser httpcommon.Browser
}

// newLagStand starts the stand inside the caller's bubble; the function it
// returns stops both ends, which the bubble needs before it ends.
func newLagStand(t *testing.T, setup lagSetup, h http.Handler) (*lagStand, func()) {
	t.Helper()
	s := &lagStand{toClient: newLagLink(setup.rtt / 2), toServer: newLagLink(setup.rtt / 2)}
	var serverEnd net.Conn = &lagConn{in: s.toServer, out: s.toClient}
	if setup.up.enabled() || setup.down.enabled() {
		s.server = newFlowConn(serverEnd, setup.up, setup.down)
		s.server.sendWindow = setup.sendWindow
		serverEnd = s.server
	}
	var clientEnd net.Conn = &lagConn{in: s.toClient, out: s.toServer}
	if setup.governed {
		s.local = newFlowClientConn(clientEnd)
		clientEnd = s.local
	}
	ln := &oneConnListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
	ln.conns <- serverEnd
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: h, Protocols: protocols}
	go srv.Serve(ln)
	tr := newH2Transport(nil, setup.governed)
	if setup.goClient {
		tr.Browser = httpcommon.Golang
	} else if setup.browser != 0 {
		tr.Browser = setup.browser
	}
	tr.AllowHTTP = true
	tr.DialTLSContext = func(context.Context, string, string, *gotls.Config) (net.Conn, error) {
		return clientEnd, nil
	}
	s.client = &http.Client{Transport: tr}
	return s, func() {
		tr.CloseIdleConnections()
		clientEnd.Close()
		serverEnd.Close()
		srv.Close()
		// The bubble's clock stops with the test: what is still under way
		// arrives first.
		time.Sleep(time.Second)
	}
}

// inBubble runs f with the clock a synctest bubble has.
func inBubble(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, f)
}

// steadyRate transfers 64 MiB, to the server if upload, and returns the rate
// in MiB/s once half has arrived and the time the first 4 MiB took. On the
// bubble's clock the bytes of a round arrive at one instant, so the rate is
// that of the whole rounds after the one half arrived in and before the last,
// which is seldom full. A fixed 32 MiB over the time since half would take a
// round more or less by where the ramp put half, and fail a faster ramp. The
// last gap is in no rate, so one longer than two round trips fails the test.
func steadyRate(t *testing.T, setup lagSetup, upload bool) (rate float64, first4 time.Duration) {
	t.Helper()
	const size = 64 << 20
	inBubble(t, func(t *testing.T) {
		var start, half time.Time
		read := func(r io.Reader) {
			buf := make([]byte, 32<<10)
			// What had arrived by the end of half's instant, and by the end
			// of the instant before the last one that brought bytes.
			var halfGot, fullGot int
			var full, last time.Time
			for got := 0; ; {
				n, err := r.Read(buf)
				if now := time.Now(); n > 0 && !now.Equal(last) {
					full, fullGot, last = last, got, now
				}
				got += n
				if got >= 4<<20 && first4 == 0 {
					first4 = time.Since(start)
				}
				if got >= size/2 && half.IsZero() {
					half = time.Now()
				}
				if n > 0 && last.Equal(half) {
					halfGot = got
				}
				if err != nil {
					rate = float64(fullGot-halfGot) / full.Sub(half).Seconds() / (1 << 20)
					if got != size {
						t.Errorf("%d of %d bytes arrived: %v", got, size, err)
					}
					if gap := last.Sub(full); gap > 2*setup.rtt {
						t.Errorf("the last bytes came %v after those before them, at a round trip of %v", gap, setup.rtt)
					}
					return
				}
			}
		}
		s, stop := newLagStand(t, setup, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if upload {
				read(r.Body)
				return
			}
			io.CopyN(w, zeroReader{}, size)
		}))
		defer stop()
		start = time.Now()
		if upload {
			resp, err := s.client.Post("http://x/", "", io.LimitReader(zeroReader{}, size))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return
		}
		resp, err := s.client.Get("http://x/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		read(resp.Body)
	})
	return rate, first4
}

// keepsRate is whether a governed transfer goes as fast as a stock one. The
// clock leaves no noise to allow for; a twentieth is for rounds that end in
// another place.
func keepsRate(governed, stock float64) bool {
	return governed >= 0.95*stock
}
