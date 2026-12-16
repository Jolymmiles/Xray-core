package multiplex

import (
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/pipe"
)

// timedLast returns its only batch together with EOF from the timed first
// read, as TimeoutWrapperReader does when both arrive at once, and reports
// a read after that.
type timedLast struct {
	b     *buf.Buffer
	again atomic.Bool
}

func (r *timedLast) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.again.Store(true)
	return nil, errors.New("read past EOF")
}

func (r *timedLast) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{r.b}, io.EOF
}

// The first payload that arrives with EOF goes out in the NEW frame and the
// session ends with a clean END, without another read (docs/FORK.md). The
// payload was dropped and the session ended with a failed END; then a
// second read could fail it.
func TestForkClientSendsAFirstBatchReadWithEOF(t *testing.T) {
	pool, cs := testPool(t, ClientStrategy{})
	b := buf.New()
	if _, err := b.WriteString("last"); err != nil {
		t.Fatal(err)
	}
	r := &timedLast{b: b}
	done := dispatchSession(t, pool, &buf.Link{Reader: r, Writer: buf.Discard})
	c := receiveCarrier(t, cs)
	defer c.cancel()
	frames := serveFrames(c)
	first := nextFrame(t, frames, "the NEW frame")
	end := nextFrame(t, frames, "the END frame")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dispatch did not return")
	}
	if first.meta.SessionStatus != SessionStatusNew || first.data != "last" {
		t.Fatalf("first frame status %d payload %q, want NEW with the last batch", first.meta.SessionStatus, first.data)
	}
	if end.meta.SessionStatus != SessionStatusEnd || end.meta.SessionID != first.meta.SessionID || end.meta.Option.Has(OptionError) {
		t.Fatalf("second frame %+v, want a clean END of session %d", end.meta, first.meta.SessionID)
	}
	if r.again.Load() {
		t.Fatal("the session read its input again after EOF")
	}
}

// refusingWriter refuses every write with err.
type refusingWriter struct{ err error }

func (w *refusingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return w.err
}

// A first write that the connection refuses, with an error wrapping EOF, is
// the write's failure, not the end of the session's input (docs/FORK.md):
// writeFirstPayload took it for a clean end.
func TestForkClientTellsAFailedFirstWriteFromTheEnd(t *testing.T) {
	in, inWriter := pipe.New(pipe.WithoutSizeLimit())
	defer inWriter.Close()
	refused := &refusingWriter{err: fmt.Errorf("first batch refused: %w", io.EOF)}
	ctx := tcpOutboundContext()
	worker := NewClientWorker(ctx, buf.Link{Reader: in, Writer: refused}, ClientStrategy{})
	defer func() {
		worker.Close()
		select {
		case <-worker.WaitClosed():
		case <-time.After(5 * time.Second):
			t.Error("the worker did not close")
		}
	}()
	s := NewSession(ctx, &buf.Link{Reader: &timedLast{b: buf.FromBytes([]byte("last"))}, Writer: buf.Discard})
	if !worker.TryAdmit(ctx, s) {
		t.Fatal("the session was not admitted")
	}
	ended, err := writeFirstPayload(s)
	if ended || err != refused.err {
		t.Fatalf("writeFirstPayload() = %v, %v, want the refused write's error", ended, err)
	}
}
