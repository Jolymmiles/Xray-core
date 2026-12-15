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
	stop := StartIntranet(t.Context(), func(context.Context, net.Destination, *buf.Link) error { return nil },
		func(ctx context.Context) (context.Context, *buf.Link, error) {
			return ctx, &buf.Link{Reader: r, Writer: buf.Discard}, nil
		})
	defer stop()
	defer release()
	select {
	case <-r.reading:
	case <-time.After(6 * time.Second):
		t.Fatal("no worker")
	}
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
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
