package multiplex

import (
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/pipe"
)

// timedLast returns its only batch together with EOF from the timed first
// read, as TimeoutWrapperReader does when both arrive at once, and EOF again
// from a read after that, as a pipe or a connection does.
type timedLast struct{ b *buf.Buffer }

func (r *timedLast) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }

func (r *timedLast) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{r.b}, io.EOF
}

// The first payload that arrives with EOF goes out in the NEW frame and the
// session ends with a clean END (docs/FORK.md). The payload was dropped and
// the session ended with a failed END.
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
	if first.meta.SessionStatus != SessionStatusNew || first.data != "last" {
		t.Fatalf("first frame status %d payload %q, want NEW with the last batch", first.meta.SessionStatus, first.data)
	}
	end := nextFrame(t, frames, "the END frame")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dispatch did not return")
	}
	if end.meta.SessionStatus != SessionStatusEnd || end.meta.SessionID != first.meta.SessionID || end.meta.Option.Has(OptionError) {
		t.Fatalf("second frame %+v, want a clean END of session %d", end.meta, first.meta.SessionID)
	}
}

// emptyFirst returns no payload from the timed first read, with err, and then
// the rest of the input.
type emptyFirst struct {
	err  error
	rest *buf.Buffer
}

func (r *emptyFirst) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{buf.New()}, r.err
}

func (r *emptyFirst) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.rest == nil {
		return nil, io.EOF
	}
	mb := buf.MultiBuffer{r.rest}
	r.rest = nil
	return mb, nil
}

// A session whose first read brings no payload opens with a NEW frame alone,
// as the header of the other clients goes alone (docs/FORK.md), also when
// the input ended with that read: the session ended with a clean END that no
// NEW preceded. The rest of the input follows in frames of its own.
func TestForkClientOpensTheSessionAfterAnEmptyFirstRead(t *testing.T) {
	for _, test := range []struct {
		name  string
		input *emptyFirst
	}{
		{"the input ends", &emptyFirst{err: io.EOF}},
		{"the input goes on", &emptyFirst{rest: buf.FromBytes([]byte("late"))}},
	} {
		t.Run(test.name, func(t *testing.T) {
			pool, cs := testPool(t, ClientStrategy{})
			more := test.input.rest != nil
			done := dispatchSession(t, pool, &buf.Link{Reader: test.input, Writer: buf.Discard})
			c := receiveCarrier(t, cs)
			defer c.cancel()
			frames := serveFrames(c)
			first := nextFrame(t, frames, "the NEW frame")
			if first.meta.SessionStatus != SessionStatusNew || first.data != "" {
				t.Fatalf("first frame status %d payload %q, want NEW alone", first.meta.SessionStatus, first.data)
			}
			if more {
				if rest := nextFrame(t, frames, "the payload"); rest.meta.SessionStatus != SessionStatusKeep || rest.data != "late" {
					t.Fatalf("second frame status %d payload %q, want KEEP with the payload", rest.meta.SessionStatus, rest.data)
				}
			}
			end := nextFrame(t, frames, "the END frame")
			if end.meta.SessionStatus != SessionStatusEnd || end.meta.SessionID != first.meta.SessionID || end.meta.Option.Has(OptionError) {
				t.Fatalf("last frame %+v, want a clean END of session %d", end.meta, first.meta.SessionID)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the dispatch did not return")
			}
		})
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
	if err := writeFirstPayload(s); err != refused.err {
		t.Fatalf("writeFirstPayload() = %v, want the refused write's error", err)
	}
}

// failedFirst returns its only batch with err from the timed first read.
type failedFirst struct {
	b   *buf.Buffer
	err error
}

func (r *failedFirst) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, r.err }

func (r *failedFirst) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{r.b}, r.err
}

// A session whose first read fails with an error other than EOF sends no
// NEW frame: its batch goes back to the pool and only a failed END goes
// out, as in upstream (docs/FORK.md). The batch went out in a NEW frame
// first.
func TestForkClientSendsNothingOfAFailedFirstRead(t *testing.T) {
	pool, cs := testPool(t, ClientStrategy{})
	b := buf.New()
	if _, err := b.WriteString("last"); err != nil {
		t.Fatal(err)
	}
	done := dispatchSession(t, pool, &buf.Link{Reader: &failedFirst{b: b, err: errors.New("reset on input")}, Writer: buf.Discard})
	c := receiveCarrier(t, cs)
	defer c.cancel()
	frames := serveFrames(c)
	end := nextFrame(t, frames, "the END frame")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the dispatch did not return")
	}
	if end.meta.SessionStatus != SessionStatusEnd || !end.meta.Option.Has(OptionError) || end.data != "" || b.Cap() != 0 {
		t.Fatalf("first frame %+v payload %q, input buffer capacity %d; want a failed END alone and the buffer released", end.meta, end.data, b.Cap())
	}
}
