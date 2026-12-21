package multiplex

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/testing/presence"
)

// countingReader reports its second read.
type countingReader struct {
	buf.Reader
	entered chan struct{}
	readN   int
}

func (r *countingReader) Interrupt() {}
func (r *countingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.readN++
	if r.readN == 2 {
		close(r.entered)
	}
	return r.Reader.ReadMultiBuffer()
}

// The run loop and shutdown both end a carrier's sessions; whichever comes
// second waits until the first has ended them, its leases closed, before it
// reports the reader's end or closes WaitClosed (docs/FORK.md). The second
// returned at once while a session the first had detached held its lease.
func TestForkCarrierEndsItsSessionsOnceForBothEnds(t *testing.T) {
	for _, first := range []string{"reader", "shutdown"} {
		t.Run(first, func(t *testing.T) {
			fixture := presence.New(t)
			const email = "end@example.org"
			scope := fixture.Scope(t, email, "192.0.2.23")
			// A status no other test, nor the other subtest, sends picks
			// this carrier's report.
			bad := byte(0x7c) // "unknown status: 124"
			if first == "shutdown" {
				bad = 0x7a // "unknown status: 122"
			}
			held, releaseLog := holdLog(t, fmt.Sprintf("unknown status: %d", bad))
			defer releaseLog()
			pr, pw := pipe.New(pipe.WithoutSizeLimit())
			defer common.Close(pw)
			r := &countingReader{Reader: pr, entered: make(chan struct{})}
			gate := &heldInterruptReader{Reader: r, entered: make(chan struct{}), release: make(chan struct{})}
			releaseInterrupt := sync.OnceFunc(func() { close(gate.release) })
			defer releaseInterrupt()
			w := NewServerWorkerWithPresence(context.Background(), func(context.Context, net.Destination, *buf.Link) error { return nil }, &buf.Link{Reader: gate, Writer: buf.Discard}, scope)
			defer w.Close()
			put := func(status SessionStatus) {
				b := buf.New()
				common.Must((FrameMetadata{SessionID: 1, SessionStatus: status, Target: net.TCPDestination(net.LocalHostIP, 80)}).WriteTo(b))
				common.Must(pw.WriteMultiBuffer(buf.MultiBuffer{b}))
			}
			put(SessionStatusNew)
			select {
			case <-r.entered:
			case <-time.After(time.Second):
				t.Fatal("no read")
			}
			w.RLock()
			s := w.sessions[1]
			w.RUnlock()
			fixture.AssertIPCount(t, email, 1)
			s.flow.access.Lock()
			unlock := sync.OnceFunc(s.flow.access.Unlock)
			defer unlock()
			if first == "reader" {
				put(SessionStatus(bad))
			} else {
				releaseInterrupt()
				w.Close()
			}
			end := time.Now().Add(3 * time.Second)
			for w.ActiveConnections() != 0 && time.Now().Before(end) {
				runtime.Gosched()
			}
			if w.ActiveConnections() != 0 {
				t.Fatal("no detachment")
			}
			var ch <-chan struct{}
			if first == "reader" {
				releaseInterrupt()
				ch = w.WaitClosed()
			} else {
				put(SessionStatus(bad))
				ch = held.entered
			}
			select {
			case <-ch:
				n := fixture.Manager().GetOnlineMap("user>>>" + email + ">>>online").Count()
				if n != 0 {
					t.Errorf("first=%s, second completion observed with %d live IP, session phase=%d, active=%d", first, n, s.phase, w.ActiveConnections())
				}
			case <-time.After(500 * time.Millisecond):
			}
			unlock()
			fixture.WaitIPs(t, email)
			select {
			case <-w.WaitClosed():
			case <-time.After(3 * time.Second):
				t.Fatal("no close")
			}
		})
	}
}
