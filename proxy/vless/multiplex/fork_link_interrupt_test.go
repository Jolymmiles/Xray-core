package multiplex

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// heldInterruptReader holds its Interrupt until released: an interrupt that
// is still on its way when the worker reports it closed.
type heldInterruptReader struct {
	buf.Reader
	entered chan struct{}
	release chan struct{}
}

func (r *heldInterruptReader) Interrupt() {
	close(r.entered)
	<-r.release
}

// WaitClosed reports a worker closed only once its link has been
// interrupted: VLESS releases its pooled body reader right after it.
func TestForkWorkerIsClosedOnlyAfterItInterruptedItsLink(t *testing.T) {
	reader, _ := pipe.New(pipe.WithoutSizeLimit())
	held := &heldInterruptReader{Reader: reader, entered: make(chan struct{}), release: make(chan struct{})}
	worker := NewServerWorker(context.Background(), noopDispatch, &transport.Link{Reader: held, Writer: buf.Discard})
	worker.Close()
	select {
	case <-held.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not interrupt its link reader")
	}
	select {
	case <-worker.WaitClosed():
		close(held.release)
		t.Fatal("the worker reported itself closed while its link interrupt was still running")
	case <-time.After(100 * time.Millisecond):
	}
	close(held.release)
	select {
	case <-worker.WaitClosed():
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not close after its link interrupt")
	}
}
