package http2

import (
	"context"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Start a pooled connection with one stream. The peer only drains the
// preface so the test controls the order of reader and writer cleanup.
func activeClientStream(t *testing.T) (*clientStream, net.Conn) {
	t.Helper()
	local, peer := net.Pipe()
	t.Cleanup(func() {
		_ = peer.Close()
		_ = local.Close()
	})
	if err := local.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, peer)
	tr := &Transport{IdleConnTimeout: 5 * time.Minute}
	cc, err := tr.NewClientConn(local)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewFramer(peer, nil).WriteSettings(); err != nil { // or settingsTimeout closes it
		t.Fatal(err)
	}
	<-cc.seenSettingsChan
	// roundTripViaPool marks the connection used before handing it out.
	atomic.StoreUint32(&cc.atomicReused, 1)
	cs := &clientStream{cc: cc, peerClosed: make(chan struct{})}
	close(cs.peerClosed)
	cc.mu.Lock()
	cc.idleTimer.Stop()
	cc.addStreamLocked(cs)
	cc.mu.Unlock()
	return cs, peer
}

func TestLastStreamDoesNotRearmClosedConn(t *testing.T) {
	cs, peer := activeClientStream(t)
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	cc := cs.cc
	select {
	case <-cc.readerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not finish after peer close")
	}
	cc.forgetStreamID(cs.ID)
	if cc.idleTimer.Stop() {
		t.Fatalf("last stream restarted the %v idle timer after reader cleanup", cc.idleTimeout)
	}
}

// Reader cleanup stops the idle timer only once it holds cc.mu, as it sets
// closed. A stop before the lock would let a writer's forgetStreamID that
// takes cc.mu in between, while closed is still false, restart the timer
// after the stop, and the closed connection would keep it.
func TestReaderCleanupStopsIdleTimerUnderLock(t *testing.T) {
	cs, peer := activeClientStream(t)
	cc := cs.cc
	cc.mu.Lock()
	locked := true
	defer func() {
		if locked {
			cc.mu.Unlock()
		}
	}()
	// The writer's forgetStreamID, holding cc.mu before cleanup does.
	delete(cc.streams, cs.ID)
	cc.idleTimer.Reset(cc.idleTimeout)
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	waitForGoroutineBlockedOnMutex(t, "(*clientConnReadLoop).cleanup")
	if !cc.idleTimer.Stop() {
		t.Fatal("reader cleanup stopped the idle timer before it held cc.mu")
	}
	cc.idleTimer.Reset(cc.idleTimeout)
	cc.mu.Unlock()
	locked = false
	select {
	case <-cc.readerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not finish after peer close")
	}
	if cc.idleTimer.Stop() {
		t.Fatalf("reader cleanup left the %v idle timer running", cc.idleTimeout)
	}
}

// waitForGoroutineBlockedOnMutex waits until a goroutine running fn waits
// for a mutex.
func waitForGoroutineBlockedOnMutex(t *testing.T, fn string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	stacks := make([]byte, 1<<20)
	for {
		n := runtime.Stack(stacks, true)
		for _, g := range strings.Split(string(stacks[:n]), "\n\n") {
			if strings.Contains(g, fn) && strings.Contains(g, "Mutex).lockSlow") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no goroutine in %s waited for a mutex", fn)
		}
		runtime.Gosched()
	}
}

// The idle callback runs between the pool reserving a connection and
// RoundTrip attempting to open a stream. Neither attempt gets a stream ID.
func TestIdleExpiryDuringReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cs, peer := activeClientStream(t)
		defer peer.Close()
		cc := cs.cc
		cc.forgetStreamID(cs.ID)
		if !cc.ReserveNewRequest() || !cc.ReserveNewRequest() {
			t.Fatal("could not reserve idle connection")
		}
		<-time.After(cc.idleTimeout + time.Second)
		synctest.Wait()
		for remaining := 2; remaining > 0; remaining-- {
			if state := cc.State(); state.Closed || state.StreamsReserved != remaining {
				t.Errorf("want open connection with %d reservations, got %+v", remaining, state)
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cc.RoundTrip(req); err != errClientConnUnusable {
				t.Fatalf("expired connection returned %v, want unusable", err)
			}
		}
		select {
		case <-cc.readerDone:
		case <-time.After(time.Second):
			t.Fatal("expired socket still open after the last reservation failed")
		}
	})
}

// A request that fails before it gets a stream leaves the connection with a
// running idle timer. writeRequest may have stopped the timer by then, and a
// timer that fires during a reservation does nothing.
func TestFailedReservationKeepsTheIdleTimeout(t *testing.T) {
	const timeout = 5 * time.Minute
	newConn := func(t *testing.T, strict bool) (*ClientConn, *Framer) {
		t.Helper()
		local, peer := net.Pipe()
		t.Cleanup(func() {
			_ = peer.Close()
			_ = local.Close()
		})
		go io.Copy(io.Discard, peer)
		cc, err := (&Transport{IdleConnTimeout: timeout, StrictMaxConcurrentStreams: strict}).NewClientConn(local)
		if err != nil {
			t.Fatal(err)
		}
		framer := NewFramer(peer, nil)
		if err := framer.WriteSettings(); err != nil { // or settingsTimeout closes it
			t.Fatal(err)
		}
		return cc, framer
	}
	endStream := func(cc *ClientConn) {
		cs := &clientStream{cc: cc, peerClosed: make(chan struct{})}
		close(cs.peerClosed)
		cc.mu.Lock()
		cc.idleTimer.Stop()
		cc.addStreamLocked(cs)
		cc.mu.Unlock()
		cc.forgetStreamID(cs.ID)
	}
	allowNoStreams := func(t *testing.T, peer *Framer) {
		t.Helper()
		if err := peer.WriteSettings(Setting{ID: SettingMaxConcurrentStreams, Val: 0}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
	}
	reserve := func(t *testing.T, cc *ClientConn) {
		t.Helper()
		if !cc.ReserveNewRequest() {
			t.Fatal("could not reserve the connection")
		}
	}
	roundTrip := func(t *testing.T, ctx context.Context, cc *ClientConn, want error) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.test/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cc.RoundTrip(req); err != want {
			t.Fatalf("RoundTrip returned %v, want %v", err, want)
		}
		synctest.Wait()
	}
	t.Run("beside a request that waits for a stream", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cc, peer := newConn(t, true)
			allowNoStreams(t, peer)
			reserve(t, cc)
			waiting, cancel := context.WithCancel(t.Context())
			defer cancel()
			request, err := http.NewRequestWithContext(waiting, http.MethodGet, "https://example.test/", nil)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := cc.RoundTrip(request)
				done <- err
			}()
			synctest.Wait()

			reserve(t, cc)
			ctx, cancelSecond := context.WithTimeout(t.Context(), time.Minute)
			defer cancelSecond()
			roundTrip(t, ctx, cc, context.DeadlineExceeded)
			time.Sleep(2 * timeout)
			synctest.Wait()
			select {
			case <-cc.readerDone:
				t.Fatal("the failed request closed the connection under the one that waits")
			default:
			}
			cancel()
			if err := <-done; err != context.Canceled {
				t.Fatalf("the waiting request returned %v, want %v", err, context.Canceled)
			}
		})
	})
	for _, test := range []struct {
		name string
		// fail fails a reserved request on a new connection and returns how
		// long the connection may stay open after that.
		fail func(*testing.T) (*ClientConn, time.Duration)
	}{
		{"the peer allows no streams", func(t *testing.T) (*ClientConn, time.Duration) {
			cc, peer := newConn(t, false)
			endStream(cc)
			reserve(t, cc)
			allowNoStreams(t, peer)
			time.Sleep(time.Minute)
			roundTrip(t, t.Context(), cc, errClientConnUnusable)
			return cc, timeout - time.Minute
		}},
		{"canceled while it waits for a stream", func(t *testing.T) (*ClientConn, time.Duration) {
			cc, peer := newConn(t, true)
			endStream(cc)
			reserve(t, cc)
			allowNoStreams(t, peer)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			roundTrip(t, ctx, cc, context.DeadlineExceeded)
			return cc, timeout
		}},
		{"canceled on a new connection past the timeout", func(t *testing.T) (*ClientConn, time.Duration) {
			cc, _ := newConn(t, false)
			reserve(t, cc)
			time.Sleep(timeout + time.Second)
			cc.reqHeaderMu <- struct{}{} // another request writes its headers
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			roundTrip(t, ctx, cc, context.Canceled)
			<-cc.reqHeaderMu
			return cc, timeout
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cc, left := test.fail(t)
				time.Sleep(left - time.Second)
				synctest.Wait()
				select {
				case <-cc.readerDone:
					t.Fatalf("the connection closed before its idle timeout: %+v", cc.State())
				default:
				}
				time.Sleep(time.Second)
				synctest.Wait()
				select {
				case <-cc.readerDone:
				default:
					t.Fatalf("the connection is open past its idle timeout: %+v", cc.State())
				}
			})
		})
	}
}

// A reserved request rejected because the connection may take no new
// streams (doNotReuse after a peer's protocol error, or a GOAWAY) gets no
// stream ID, so forgetStreamID never runs for it. Releasing the last
// reservation closes the connection once it is idle, as forgetStreamID
// does, instead of leaving it open with no timer.
func TestRejectedReservationClosesConnThatMustNotBeReused(t *testing.T) {
	for name, refuse := range map[string]func(*ClientConn){
		"doNotReuse": (*ClientConn).SetDoNotReuse,
		"GOAWAY": func(cc *ClientConn) {
			cc.mu.Lock()
			cc.goAway = &GoAwayFrame{}
			cc.mu.Unlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cs, peer := activeClientStream(t)
				defer peer.Close()
				cc := cs.cc
				if !cc.ReserveNewRequest() {
					t.Fatal("could not reserve the connection")
				}
				refuse(cc)
				// The connection still holds the reservation, so the last
				// stream's end does not close it.
				cc.forgetStreamID(cs.ID)
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/", nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := cc.RoundTrip(req); err != errClientConnUnusable {
					t.Fatalf("refused connection returned %v, want unusable", err)
				}
				<-time.After(3 * cc.idleTimeout)
				synctest.Wait()
				select {
				case <-cc.readerDone:
				default:
					t.Fatalf("socket still open %v after the rejection: %+v", 3*cc.idleTimeout, cc.State())
				}
			})
		})
	}
}
