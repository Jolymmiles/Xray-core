package buf_test

import (
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	. "github.com/xtls/xray-core/common/buf"
)

type lastBatchReader struct{ mb MultiBuffer }

func (r *lastBatchReader) ReadMultiBuffer() (MultiBuffer, error) { return nil, io.EOF }

func (r *lastBatchReader) ReadMultiBufferTimeout(time.Duration) (MultiBuffer, error) {
	mb := r.mb
	r.mb = nil
	return mb, io.EOF
}

type collectWriter struct{ got string }

func (w *collectWriter) WriteMultiBuffer(mb MultiBuffer) error {
	w.got += mb.String()
	ReleaseMulti(mb)
	return nil
}

// A read that returns its last batch with EOF delivers the batch before the
// error (docs/FORK.md): CopyOnceTimeout used to return the error and drop
// the batch, unreleased.
func TestCopyOnceTimeoutDeliversTheBatchReadWithAnError(t *testing.T) {
	writer := &collectWriter{}
	err := CopyOnceTimeout(&lastBatchReader{mb: MultiBuffer{FromBytes([]byte("last"))}}, writer, time.Second)
	if err != io.EOF {
		t.Fatalf("CopyOnceTimeout() = %v, want io.EOF", err)
	}
	if writer.got != "last" {
		t.Fatalf("delivered %q, want the last batch", writer.got)
	}
}

// A batch of empty buffers read with an error goes back to the pool: no
// writer takes it.
func TestCopyOnceTimeoutReleasesAnEmptyBatchReadWithAnError(t *testing.T) {
	b := New()
	defer b.Release()
	err := CopyOnceTimeout(&lastBatchReader{mb: MultiBuffer{b}}, &collectWriter{}, time.Second)
	if err != io.EOF || b.Cap() != 0 {
		t.Fatalf("CopyOnceTimeout() = %v and kept a buffer of capacity %d, want io.EOF and the buffer released", err, b.Cap())
	}
}

type emptyLastBatchReader struct{ mb MultiBuffer }

func (r *emptyLastBatchReader) ReadMultiBuffer() (MultiBuffer, error) {
	mb := r.mb
	r.mb = nil
	return mb, io.EOF
}

// Copy releases a batch of empty buffers that a read returns with an error:
// no writer takes it (docs/FORK.md).
func TestCopyReleasesAnEmptyBatchReadWithAnError(t *testing.T) {
	b := New()
	defer b.Release()
	writer := &collectWriter{}
	if err := Copy(&emptyLastBatchReader{mb: MultiBuffer{b}}, writer); err != nil {
		t.Fatalf("Copy() = %v, want nil at EOF", err)
	}
	if b.Cap() != 0 {
		t.Fatalf("Copy kept a buffer of capacity %d, want it released", b.Cap())
	}
}

// A buffered writer that allocated its buffer and holds nothing returns the
// buffer to the pool when it flushes (docs/FORK.md): the Trojan client's
// header writer did so on a request that ended with an empty first read.
func TestBufferedWriterReleasesAnEmptyBufferOnFlush(t *testing.T) {
	w := NewBufferedWriter(&collectWriter{})
	if _, err := w.Write(nil); err != nil {
		t.Fatal(err)
	}
	b := w.BufferForTest()
	if b == nil {
		t.Fatal("the writer allocated no buffer")
	}
	if err := w.SetBuffered(false); err != nil {
		t.Fatal(err)
	}
	if w.BufferForTest() != nil || b.Cap() != 0 {
		t.Fatalf("after the flush the writer holds %p and the buffer has capacity %d, want none and a released buffer", w.BufferForTest(), b.Cap())
	}
}

// A read error other than EOF comes as a read error, after its batch was
// written, so that a client tells it from a failed write (docs/FORK.md).
func TestCopyFirstTimeoutMarksAReadError(t *testing.T) {
	writer := &collectWriter{}
	reset := errors.New("reset")
	ended, err := CopyFirstTimeout(&lastBatchReaderErr{mb: MultiBuffer{FromBytes([]byte("last"))}, err: reset}, writer, time.Second)
	if ended || !IsReadError(err) || !errors.Is(err, reset) || writer.got != "last" {
		t.Fatalf("ended=%v err=%v (read error %v) wrote %q", ended, err, IsReadError(err), writer.got)
	}
}

type lastBatchReaderErr struct {
	mb  MultiBuffer
	err error
}

func (r *lastBatchReaderErr) ReadMultiBuffer() (MultiBuffer, error) { return nil, r.err }

func (r *lastBatchReaderErr) ReadMultiBufferTimeout(time.Duration) (MultiBuffer, error) {
	mb := r.mb
	r.mb = nil
	return mb, r.err
}

type failingWriter struct{ err error }

func (w failingWriter) WriteMultiBuffer(mb MultiBuffer) error {
	ReleaseMulti(mb)
	return w.err
}

type timeoutReader struct{}

func (timeoutReader) ReadMultiBuffer() (MultiBuffer, error) { return nil, io.EOF }

func (timeoutReader) ReadMultiBufferTimeout(time.Duration) (MultiBuffer, error) {
	return nil, ErrReadTimeout
}

// CopyFirstTimeout, the first read of the Trojan, Shadowsocks, VMess and
// Mux.Cool clients, releases an empty batch read with EOF and reports the
// end, passes a timeout on, and returns a write error that comes with EOF as
// the write error it is (docs/FORK.md).
func TestCopyFirstTimeoutOutcomes(t *testing.T) {
	t.Run("empty EOF", func(t *testing.T) {
		b := New()
		defer b.Release()
		writer := &collectWriter{}
		ended, err := CopyFirstTimeout(&lastBatchReader{mb: MultiBuffer{b}}, writer, time.Second)
		if !ended || err != nil || writer.got != "" || b.Cap() != 0 {
			t.Fatalf("ended=%v err=%v wrote %q kept capacity %d", ended, err, writer.got, b.Cap())
		}
	})
	t.Run("timeout", func(t *testing.T) {
		ended, err := CopyFirstTimeout(timeoutReader{}, &collectWriter{}, time.Millisecond)
		if ended || err != ErrReadTimeout {
			t.Fatalf("ended=%v err=%v, want ErrReadTimeout", ended, err)
		}
	})
	t.Run("write error with EOF", func(t *testing.T) {
		rejected := fmt.Errorf("upload rejected: %w", io.EOF)
		ended, err := CopyFirstTimeout(&lastBatchReader{mb: MultiBuffer{FromBytes([]byte("last"))}}, failingWriter{rejected}, time.Second)
		if ended || err != rejected || IsReadError(err) {
			t.Fatalf("ended=%v err=%v, want the write error", ended, err)
		}
	})
}
