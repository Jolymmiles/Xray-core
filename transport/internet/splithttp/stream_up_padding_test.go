package splithttp

import (
	"sync/atomic"
	"testing"
	"time"
)

// The stream-up response pads its downlink at once and then after an
// interval drawn anew for each write (docs/FORK.md). Upstream's b56ffef3 drew
// one interval per request and wrote nothing before it, so a quiet
// stream-up response showed strictly periodic writes that started 20 to 80 s
// after its headers.
func TestStreamUpPaddingWritesAtOnceAndDrawsEachInterval(t *testing.T) {
	writes := make(chan struct{}, 16)
	var draws atomic.Int32
	padding := startStreamUpPadding(func() error {
		writes <- struct{}{}
		return nil
	}, func() time.Duration {
		draws.Add(1)
		return 10 * time.Millisecond
	})
	defer padding.Stop()

	select {
	case <-writes:
	case <-time.After(time.Second):
		t.Fatal("the first padding write did not come at once")
	}
	for range 3 {
		select {
		case <-writes:
		case <-time.After(5 * time.Second):
			t.Fatal("the padding stopped after its first write")
		}
	}
	if n := draws.Load(); n < 3 {
		t.Fatalf("drew %d intervals for 4 writes, want one per write", n)
	}
}

// A write that fails, as one does once the connection closed, ends the
// padding without another draw.
func TestStreamUpPaddingEndsOnAFailedWrite(t *testing.T) {
	var writes, draws atomic.Int32
	padding := startStreamUpPadding(func() error {
		writes.Add(1)
		return errClosedForTest
	}, func() time.Duration {
		draws.Add(1)
		return time.Millisecond
	})
	defer padding.Stop()
	deadline := time.Now().Add(time.Second)
	for writes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if writes.Load() != 1 || draws.Load() != 0 {
		t.Fatalf("after a failed write: %d writes and %d draws, want 1 and 0", writes.Load(), draws.Load())
	}
}

var errClosedForTest = errClosed("closed")

type errClosed string

func (e errClosed) Error() string { return string(e) }
