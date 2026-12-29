package proxy

import (
	"context"
	"io"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"github.com/xtls/xray-core/common/buf"
)

// dropReader blocks until its flow ends or it is interrupted.
type dropReader struct {
	ended       chan struct{}
	interrupted chan struct{}
	interrupts  atomic.Int32
}

func newDropReader() *dropReader {
	return &dropReader{ended: make(chan struct{}), interrupted: make(chan struct{})}
}

func (r *dropReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	select {
	case <-r.ended:
		return nil, io.EOF
	case <-r.interrupted:
		return nil, io.ErrClosedPipe
	}
}

func (r *dropReader) Interrupt() {
	if r.interrupts.Add(1) == 1 {
		close(r.interrupted)
	}
}

func TestDropUDPLeavesAnEndedFlowAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		reader := newDropReader()
		close(reader.ended)
		DropUDP(ctx, reader)
		time.Sleep(90 * time.Second)
		cancel()
		synctest.Wait()
		if n := reader.interrupts.Load(); n != 0 {
			t.Fatalf("DropUDP interrupted the reader %d times after it returned", n)
		}
	})
}

// A stopped timer lets go of the context of a flow that has ended, and of all
// that hangs on it, instead of holding it for 30 to 89 s.
func TestDropUDPReleasesTheContextOfAnEndedFlow(t *testing.T) {
	type key struct{}
	type value struct{ payload [64]byte }
	held := func() weak.Pointer[value] {
		v := new(value)
		reader := newDropReader()
		close(reader.ended)
		DropUDP(context.WithValue(context.Background(), key{}, v), reader)
		return weak.Make(v)
	}()
	for deadline := time.Now().Add(5 * time.Second); held.Value() != nil; {
		if time.Now().After(deadline) {
			t.Fatal("the context of an ended flow is still held")
		}
		runtime.GC()
	}
}

func TestDropUDPEndsAnIdleOrCanceledFlow(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			DropUDP(t.Context(), newDropReader())
			if waited := time.Since(start); waited < 30*time.Second || waited > 90*time.Second {
				t.Fatalf("DropUDP drained an idle flow for %v, want 30 to 90 s", waited)
			}
		})
	})
	t.Run("canceled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			start := time.Now()
			time.AfterFunc(time.Second, cancel)
			DropUDP(ctx, newDropReader())
			if waited := time.Since(start); waited != time.Second {
				t.Fatalf("DropUDP returned %v after the start, want at the cancellation after 1s", waited)
			}
		})
	})
}

// The reader of an inbound of WireGuard, MASQUE or TUN lies under a timeout
// wrapper, two with the statistics of a user, and only its end stops the read
// that waits for it (XTLS/Xray-core#7784).
func TestDropUDPEndsAFlowUnderTimeoutWrappers(t *testing.T) {
	for _, wrappers := range []int{1, 2} {
		t.Run(strconv.Itoa(wrappers), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				inbound := newDropReader()
				var reader buf.Reader = inbound
				for range wrappers {
					reader = &buf.TimeoutWrapperReader{Reader: reader}
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				returned := make(chan struct{})
				go func() {
					defer close(returned)
					DropUDP(ctx, reader)
				}()
				time.AfterFunc(time.Second, cancel)
				select {
				case <-returned:
				case <-time.After(time.Hour):
					inbound.Interrupt()
					t.Fatal("DropUDP still waits an hour after its flow was canceled")
				}
			})
		})
	}
}
