package splithttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	gotls "crypto/tls"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/http2/httpcommon"
	"golang.org/x/net/http2"
)

// flowClient is an XHTTP-like HTTP/2 client: x/net's transport over a dialed
// connection, optionally governed, keeping the governed connections around.
// They close with the test: a governed connection holds its flowGroup until
// it closes, and one left to the server's close lingers past the test.
type flowClient struct {
	*http.Client
	mu    sync.Mutex
	conns []*flowConn
}

func newFlowTestClient(t testing.TB, addr string, governed bool) *flowClient {
	fc := &flowClient{}
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, _ string, _ *gotls.Config) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil || !governed {
				return c, err
			}
			g := newFlowClientConn(c)
			fc.mu.Lock()
			fc.conns = append(fc.conns, g)
			fc.mu.Unlock()
			return g, nil
		},
	}
	fc.Client = &http.Client{Transport: tr}
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		fc.mu.Lock()
		defer fc.mu.Unlock()
		for _, c := range fc.conns {
			c.Close()
		}
	})
	return fc
}

func (fc *flowClient) each(f func(c *flowConn)) {
	fc.mu.Lock()
	conns := append([]*flowConn(nil), fc.conns...)
	fc.mu.Unlock()
	for _, c := range conns {
		c.mu.Lock()
		f(c)
		c.mu.Unlock()
	}
}

var clientCases = []struct {
	name     string
	up, down flowLimit
}{
	{"stock server", flowLimit{}, flowLimit{}},
	{"governed server", testUp, testDown},
}

func TestFlowClientSlowReaderBounded(t *testing.T) {
	for _, sc := range clientCases {
		for _, governed := range []bool{true, false} {
			var written atomic.Int64
			_, addr := startFlowServer(t, sc.up, sc.down, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				buf := make([]byte, 16<<10)
				for {
					n, err := w.Write(buf)
					written.Add(int64(n))
					if err != nil {
						return
					}
				}
			}))
			client := newFlowTestClient(t, addr, governed)
			resp, err := client.Get("http://x/down")
			if err != nil {
				t.Fatal(err)
			}
			var consumed atomic.Int64
			stop := make(chan struct{})
			go slowCopy(resp.Body, 256<<10, &consumed, stop)
			time.Sleep(3 * time.Second)
			var unread int64
			client.each(func(c *flowConn) {
				for _, s := range c.streams {
					unread = max(unread, s.downSent-s.down.returned)
				}
			})
			gap := written.Load() - consumed.Load()
			close(stop)
			resp.Body.Close()
			t.Logf("%s, governed client %v: server wrote %d, client read %d, gap %d, unread at client %d", sc.name, governed, written.Load(), consumed.Load(), gap, unread)
			// In front of a governed server the client leaves its downloads
			// to it, see appendRestock, and is held as an official client is:
			// to the server's send window.
			serverGoverned := sc.down.enabled()
			if governed && !serverGoverned && unread > int64(h2InitWindow)+64<<10 {
				t.Fatalf("%s: unread at the governed client %d", sc.name, unread)
			}
			if governed && !serverGoverned && gap > 512<<10 {
				t.Fatalf("%s: gap %d between written and read", sc.name, gap)
			}
			if governed && serverGoverned && gap > flowServerSendWindow+512<<10 {
				t.Fatalf("%s: gap %d between written and read, over the server's send window", sc.name, gap)
			}
		}
	}
}

func TestFlowClientIntegrityDuplex(t *testing.T) {
	for _, sc := range clientCases {
		_, addr := startFlowServer(t, sc.up, sc.down, true, http.HandlerFunc(echoHandler))
		client := newFlowTestClient(t, addr, true)
		var wg sync.WaitGroup
		errs := make(chan error, 16)
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				data := make([]byte, 1<<20+mrand.IntN(3<<20))
				rand.Read(data)
				pr, pw := io.Pipe()
				go func() {
					for off := 0; off < len(data); {
						n := min(len(data)-off, 1+mrand.IntN(64<<10))
						if _, err := pw.Write(data[off : off+n]); err != nil {
							return
						}
						off += n
					}
					pw.Close()
				}()
				req, _ := http.NewRequest("POST", "http://x/echo", pr)
				resp, err := client.Do(req)
				if err != nil {
					errs <- err
					return
				}
				defer resp.Body.Close()
				got, err := io.ReadAll(resp.Body)
				if err != nil {
					errs <- err
					return
				}
				if sha256.Sum256(got) != sha256.Sum256(data) {
					errs <- io.ErrShortBuffer
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("%s: %v", sc.name, err)
		}
	}
}

// A governed client reads as fast as a stock one, from a stock server and
// from a governed one, see TestFlowFastReaderKeepsThroughput.
func TestFlowClientKeepsThroughput(t *testing.T) {
	for _, rtt := range []time.Duration{40 * time.Millisecond, 150 * time.Millisecond} {
		for _, sc := range clientCases {
			setup := lagSetup{rtt: rtt, up: sc.up, down: sc.down}
			base, baseRamp := steadyRate(t, setup, false)
			setup.governed = true
			gov, govRamp := steadyRate(t, setup, false)
			t.Logf("%s rtt=%v: steady stock client %.1f MiB/s, governed client %.1f MiB/s; first 4 MiB %v / %v",
				sc.name, rtt, base, gov, baseRamp, govRamp)
			if !keepsRate(gov, base) {
				t.Errorf("%s rtt=%v: governed client steady %.1f MiB/s of a stock one's %.1f", sc.name, rtt, gov, base)
			}
		}
	}
}

// The client's stack is the one of the browser its TLS fingerprint is of, each
// with windows and steps of credit of its own: Firefox's gives a stream most
// of its 12 MiB as it opens it, Safari's credits each 500000 bytes of 2 MiB.
// Governed at either end or at both, a download keeps the rate the stack has
// with a stock server, or the one Go's window gives where that is lower.
func TestFlowKeepsThroughputOfEveryBrowser(t *testing.T) {
	for _, browser := range []struct {
		name string
		httpcommon.Browser
	}{{"Firefox", httpcommon.Firefox}, {"Safari", httpcommon.Safari}} {
		for _, rtt := range []time.Duration{40 * time.Millisecond, 150 * time.Millisecond} {
			stock, _ := steadyRate(t, lagSetup{rtt: rtt, browser: browser.Browser}, false)
			golang, _ := steadyRate(t, lagSetup{rtt: rtt, goClient: true}, false)
			for _, end := range []struct {
				name             string
				server, governed bool
				want             float64
			}{
				{"client", false, true, stock},
				{"server", true, false, min(stock, golang)},
				{"client and server", true, true, min(stock, golang)},
			} {
				setup := lagSetup{rtt: rtt, browser: browser.Browser, governed: end.governed}
				if end.server {
					setup.up, setup.down, setup.sendWindow = flowDefault, flowDefault, flowServerSendWindow
				}
				rate, _ := steadyRate(t, setup, false)
				t.Logf("%s rtt=%v, governed %s: %.1f MiB/s, stock %.1f, Go %.1f", browser.name, rtt, end.name, rate, stock, golang)
				if !keepsRate(rate, end.want) {
					t.Errorf("%s rtt=%v: governed at the %s %.1f MiB/s, want %.1f", browser.name, rtt, end.name, rate, end.want)
				}
			}
		}
	}
}

func TestFlowClientMeasuresRTT(t *testing.T) {
	_, addr := startFlowServer(t, flowLimit{}, flowLimit{}, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 30; i++ {
			w.Write(make([]byte, 32<<10))
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	}))
	client := newFlowTestClient(t, lagProxy(t, addr, 25*time.Millisecond), true)
	resp, err := client.Get("http://x/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	var rtt time.Duration
	client.each(func(c *flowConn) { rtt = max(rtt, c.currentRTT()) })
	t.Logf("client measured rtt %v", rtt)
	if rtt < 40*time.Millisecond || rtt > 200*time.Millisecond {
		t.Fatalf("rtt %v is off the 50ms path", rtt)
	}
}

func TestFlowClientStreamStateReleased(t *testing.T) {
	for _, sc := range clientCases {
		_, addr := startFlowServer(t, sc.up, sc.down, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/hang":
				<-r.Context().Done()
			default:
				io.Copy(io.Discard, r.Body)
				w.Write(make([]byte, 100<<10))
			}
		}))
		client := newFlowTestClient(t, addr, true)
		var wg sync.WaitGroup
		for i := 0; i < 300; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(1+mrand.IntN(100))*time.Millisecond)
				defer cancel()
				var req *http.Request
				switch i % 3 {
				case 0:
					req, _ = http.NewRequestWithContext(ctx, "POST", "http://x/ok", io.LimitReader(zeroReader{}, 64<<10))
				case 1:
					req, _ = http.NewRequestWithContext(ctx, "GET", "http://x/hang", nil)
				default:
					req, _ = http.NewRequestWithContext(context.Background(), "GET", "http://x/ok", nil)
				}
				if resp, err := client.Do(req); err == nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}(i)
		}
		wg.Wait()
		deadline := time.Now().Add(5 * time.Second)
		for {
			left := 0
			client.each(func(c *flowConn) {
				if !c.closed {
					left += len(c.streams)
				}
			})
			if left == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d stream states left on the client", sc.name, left)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// TestFlowChainedGovernorsSlowReaders puts a governor at both ends of twelve
// downloads, as on a bridge in front of a governed server, and reads them in
// stops and starts, so the server's caps shrink. The client sees the server
// govern and leaves the downloads to it, see appendRestock: every download
// must still complete, and the client must hold nothing back. Two governors
// that each held credit once waited for each other, see flowShownDown.
// It runs without the server's send window and with the default one.
//
// The readers pause after every read until a cap has been seen to fall at
// both ends, so the state the test is about is reached before it is judged,
// and only then read in the stops and starts of the seed. The seed is logged
// and XRAY_FLOW_TEST_SEED sets it.
func TestFlowChainedGovernorsSlowReaders(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sendWindow int64
	}{{"no send window", 0}, {"default send window", flowServerSendWindow}} {
		t.Run(tc.name, func(t *testing.T) { chainedSlowReaders(t, tc.sendWindow) })
	}
}

// lowestDownCap is the smallest download cap among the streams of conns.
func lowestDownCap(conns []*flowConn) int32 {
	lowest := int32(math.MaxInt32)
	for _, c := range conns {
		c.mu.Lock()
		for _, s := range c.streams {
			lowest = min(lowest, s.down.cap)
		}
		c.mu.Unlock()
	}
	return lowest
}

// logDownState writes what each stream of conns holds, for a download that
// has stopped.
func logDownState(t *testing.T, end string, conns []*flowConn) {
	for n, c := range conns {
		c.mu.Lock()
		t.Logf("%s connection %d: client window %d shown %d, incremental %v, send window %d, client holds %d, %d streams",
			end, n, c.clientInit, c.clientShown, c.incremental, c.sendWindow, c.clientHolds(), len(c.streams))
		for id, s := range c.streams {
			t.Logf("  stream %d: cap %d, sent %d, forwarded %d, returned %d, server done %v, waiting %v",
				id, s.down.cap, s.downSent, s.downForwarded, s.down.returned, s.serverDone, !s.down.waiting.IsZero())
		}
		c.mu.Unlock()
	}
}

func chainedSlowReaders(t *testing.T, sendWindow int64) {
	const size = 3 << 20
	tl, addr := startFlowServer(t, testUp, testDown, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 16<<10)
		for left := size; left > 0; left -= len(buf) {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	tl.mu.Lock()
	tl.sendWindow = sendWindow
	tl.mu.Unlock()
	client := newFlowTestClient(t, addr, true)
	serverConns := func() []*flowConn {
		tl.mu.Lock()
		defer tl.mu.Unlock()
		return append([]*flowConn(nil), tl.conns...)
	}
	clientConns := func() []*flowConn {
		client.mu.Lock()
		defer client.mu.Unlock()
		return append([]*flowConn(nil), client.conns...)
	}

	// The pauses of each reader come from the seed, so a failing pacing can
	// be run again.
	seed := uint64(time.Now().UnixNano())
	if set := os.Getenv("XRAY_FLOW_TEST_SEED"); set != "" {
		var err error
		if seed, err = strconv.ParseUint(set, 10, 64); err != nil {
			t.Fatalf("XRAY_FLOW_TEST_SEED: %v", err)
		}
	}
	t.Logf("seed %d", seed)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Watch the caps: the test means nothing unless they shrink at both ends.
	lowServer, lowClient := int32(math.MaxInt32), int32(math.MaxInt32)
	var fell atomic.Bool
	fallBy := time.Now().Add(20 * time.Second)
	watched := make(chan struct{})
	stop := make(chan struct{})
	go func() {
		defer close(watched)
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				lowServer = min(lowServer, lowestDownCap(serverConns()))
				lowClient = min(lowClient, lowestDownCap(clientConns()))
				if lowServer < flowStartWindow {
					fell.Store(true)
				}
			}
		}
	}()

	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rng := mrand.New(mrand.NewPCG(seed, uint64(i)))
			req, _ := http.NewRequestWithContext(ctx, "GET", "http://x/down", nil)
			resp, err := client.Do(req)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			buf := make([]byte, 8<<10)
			got := 0
			for {
				n, err := resp.Body.Read(buf)
				got += n
				if err == io.EOF {
					break
				}
				if err != nil {
					errs <- fmt.Errorf("download %d after %d of %d bytes: %w", i, got, size, err)
					return
				}
				switch {
				case !fell.Load() && time.Now().Before(fallBy):
					// A slow reader, until the caps have fallen.
					time.Sleep(time.Duration(1+rng.IntN(20)) * time.Millisecond)
				case got < size*2/3 && rng.IntN(8) == 0:
					// Then stops and starts for the first two thirds.
					time.Sleep(time.Duration(rng.IntN(60)) * time.Millisecond)
				}
			}
			if got != size {
				errs <- fmt.Errorf("download %d read %d bytes, want %d", i, got, size)
			}
		}()
	}
	wg.Wait()
	close(stop)
	<-watched
	close(errs)
	failed := false
	for err := range errs {
		t.Error(err)
		failed = true
	}
	if failed {
		logDownState(t, "server", serverConns())
		logDownState(t, "client", clientConns())
		t.FailNow()
	}
	if lowServer >= flowStartWindow {
		t.Fatalf("lowest cap seen: server %d, client %d; the server's must fall under the starting %d", lowServer, lowClient, flowStartWindow)
	}
	for _, c := range clientConns() {
		c.mu.Lock()
		// A connection the transport dialed and never used saw no reply.
		deferred := !c.serverReplied || c.peerGoverned && !c.restock
		c.mu.Unlock()
		if !deferred {
			t.Fatal("the client did not leave its downloads to the governed server")
		}
	}
	t.Logf("lowest cap seen: server %d, client %d", lowServer, lowClient)
}
