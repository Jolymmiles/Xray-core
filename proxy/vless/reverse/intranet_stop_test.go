package reverse

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// The stop function of StartIntranet returns only once the loop has ended,
// with an open in progress, so a removed VLESS reverse outbound owns no
// work after Handler.Close (docs/FORK.md). Upstream's returns a bare
// context.CancelFunc.
func TestStartIntranetStopWaitsForAnOpenInProgress(t *testing.T) {
	opened := make(chan struct{})
	release := make(chan struct{})
	exited := make(chan struct{})
	stop := StartIntranet(context.Background(), func(context.Context, net.Destination, *buf.Link) error { return nil },
		func(ctx context.Context) (context.Context, *buf.Link, error) {
			defer close(exited)
			close(opened)
			<-ctx.Done()
			<-release
			return nil, nil, ctx.Err()
		})
	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the intranet did not open a carrier")
	}
	stopped := make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		close(release)
		t.Fatal("stop returned while the open was still cleaning up")
	case <-time.After(time.Second):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return after the open ended")
	}
	select {
	case <-exited:
	default:
		t.Fatal("stop returned before the open did")
	}
}

// heldInterruptLink is a carrier link whose interrupt holds until release
// closes; its reader returns once the interrupt does.
type heldInterruptLink struct{ reading, interrupting, release, returned chan struct{} }

func (r *heldInterruptLink) ReadMultiBuffer() (buf.MultiBuffer, error) {
	close(r.reading)
	<-r.returned
	return nil, io.EOF
}
func (r *heldInterruptLink) Interrupt() { close(r.interrupting); <-r.release; close(r.returned) }

// Stop also waits for the workers of established carriers to finish, their
// links interrupted (docs/FORK.md); it used to cancel them and return.
func TestStartIntranetStopWaitsForItsWorkers(t *testing.T) {
	r := &heldInterruptLink{make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})}
	release := sync.OnceFunc(func() { close(r.release) })
	stop := boundedStop(t, StartIntranet(t.Context(), func(context.Context, net.Destination, *buf.Link) error { return nil },
		func(ctx context.Context) (context.Context, *buf.Link, error) {
			return ctx, &buf.Link{Reader: r, Writer: buf.Discard}, nil
		}))
	t.Cleanup(release) // runs before the bounded stop's wait
	select {
	case <-r.reading:
	case <-time.After(6 * time.Second):
		t.Fatal("no worker")
	}
	stopped := stop()
	select {
	case <-r.interrupting:
	case <-time.After(2 * time.Second):
		t.Fatal("worker not interrupted")
	}
	select {
	case <-stopped:
		t.Error("stop returned before established worker completed its link interrupt")
	case <-time.After(time.Second):
	}
	release()
	select {
	case <-r.returned:
	case <-time.After(time.Second):
		t.Fatal("interrupt stuck")
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stop stuck")
	}
}

// endingLink is a carrier link whose read ends when end closes and whose
// interrupt then holds until release closes.
type endingLink struct{ reading, end, interrupting, release chan struct{} }

func newEndingLink() *endingLink {
	return &endingLink{make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})}
}

func (r *endingLink) ReadMultiBuffer() (buf.MultiBuffer, error) {
	select {
	case <-r.reading:
	default:
		close(r.reading)
	}
	<-r.end
	return nil, io.EOF
}

func (r *endingLink) Interrupt() {
	select {
	case <-r.interrupting:
	default:
		close(r.interrupting)
	}
	<-r.release
}

// Stop waits too for a worker that is no longer counted as active: one whose
// carrier ended and whose link's interrupt still holds, which the loop has
// already replaced (docs/FORK.md).
func TestStartIntranetStopWaitsForAReplacedWorker(t *testing.T) {
	links := make(chan *endingLink, 8)
	stop := boundedStop(t, StartIntranet(t.Context(), func(context.Context, net.Destination, *buf.Link) error { return nil },
		func(ctx context.Context) (context.Context, *buf.Link, error) {
			r := newEndingLink()
			links <- r
			return ctx, &buf.Link{Reader: r, Writer: buf.Discard}, nil
		}))
	var opened []*endingLink
	// Runs before the bounded stop's wait: every link admitted ends.
	t.Cleanup(func() {
		for _, r := range opened {
			for _, c := range []chan struct{}{r.end, r.release} {
				select {
				case <-c:
				default:
					close(c)
				}
			}
		}
	})
	next := func(what string) *endingLink {
		t.Helper()
		select {
		case r := <-links:
			opened = append(opened, r)
			select {
			case <-r.reading:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s did not read its link", what)
			}
			return r
		case <-time.After(10 * time.Second):
			t.Fatalf("the loop opened no %s", what)
			return nil
		}
	}
	replaced := next("first worker")
	// Its carrier ends: the worker closes, and its link's interrupt holds.
	close(replaced.end)
	select {
	case <-replaced.interrupting:
	case <-time.After(5 * time.Second):
		t.Fatal("the ended worker did not interrupt its link")
	}
	replacement := next("replacement")
	// The replacement finishes at once when stop interrupts it; only the
	// replaced worker holds.
	close(replacement.release)
	close(replacement.end)

	stopped := stop()
	select {
	case <-stopped:
		t.Fatal("stop returned while the replaced worker's interrupt still held")
	case <-time.After(time.Second):
	}
	close(replaced.release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return after the replaced worker finished")
	}
}

// boundedStop runs stop once, in its own goroutine, and returns a function
// that starts it if needed and gives the channel closed when it returned; a
// cleanup waits for that with a deadline instead of calling stop again.
func boundedStop(t *testing.T, stop func()) func() <-chan struct{} {
	start := sync.OnceValue(func() <-chan struct{} {
		done := make(chan struct{})
		go func() {
			stop()
			close(done)
		}()
		return done
	})
	t.Cleanup(func() {
		select {
		case <-start():
		case <-time.After(5 * time.Second):
			t.Error("stop did not return")
		}
	})
	return start
}
