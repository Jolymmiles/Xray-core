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

// Discard returns what a buffered writer holds to the pool without writing
// it, for a request that ends before its first write (docs/FORK.md); the
// writer stays usable.
func TestBufferedWriterDiscardsWhatItHolds(t *testing.T) {
	writer := &collectWriter{}
	w := NewBufferedWriter(writer)
	if _, err := w.Write([]byte("header")); err != nil {
		t.Fatal(err)
	}
	b := w.BufferForTest()
	w.Discard()
	if w.BufferForTest() != nil || b.Cap() != 0 || writer.got != "" {
		t.Fatalf("after Discard the writer holds %p, the buffer has capacity %d and %q was written, want none, a released buffer and nothing", w.BufferForTest(), b.Cap(), writer.got)
	}
	w.Discard() // nothing held
	if _, err := w.Write([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if err := w.SetBuffered(false); err != nil {
		t.Fatal(err)
	}
	if writer.got != "next" {
		t.Fatalf("wrote %q after Discard, want %q", writer.got, "next")
	}
}

// A read error other than EOF writes nothing: the batch read with it goes
// back to the pool, and the error comes as a read error, so that a client
// tells it from a failed write and sends nothing either (docs/FORK.md).
// Upstream and sing-box send nothing for a request whose first read failed;
// the fork wrote the batch first.
func TestCopyFirstTimeoutWritesNothingOnAReadError(t *testing.T) {
	b := New()
	defer b.Release()
	if _, err := b.WriteString("last"); err != nil {
		t.Fatal(err)
	}
	writer := &collectWriter{}
	reset := errors.New("reset")
	err := CopyFirstTimeout(&lastBatchReaderErr{mb: MultiBuffer{b}, err: reset}, writer, time.Second)
	if !IsReadError(err) || !errors.Is(err, reset) || writer.got != "" || b.Cap() != 0 {
		t.Fatalf("err=%v (read error %v) wrote %q kept capacity %d", err, IsReadError(err), writer.got, b.Cap())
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

// emptyFirstReader returns mb from its timed first read, without an error.
type emptyFirstReader struct{ mb MultiBuffer }

func (r *emptyFirstReader) ReadMultiBuffer() (MultiBuffer, error) { return nil, io.EOF }

func (r *emptyFirstReader) ReadMultiBufferTimeout(time.Duration) (MultiBuffer, error) {
	return r.mb, nil
}

// CopyFirstTimeout, the first read of the Trojan, Shadowsocks, VMess and
// Mux.Cool clients, writes the last batch read with EOF and releases an empty
// one, both without an error, releases an empty batch read without an error,
// which a chunk writer would encode as the end of the request, passes a
// timeout on, and returns a write error that comes with EOF as the write
// error it is (docs/FORK.md).
func TestCopyFirstTimeoutOutcomes(t *testing.T) {
	t.Run("batch with EOF", func(t *testing.T) {
		writer := &collectWriter{}
		err := CopyFirstTimeout(&lastBatchReader{mb: MultiBuffer{FromBytes([]byte("last"))}}, writer, time.Second)
		if err != nil || writer.got != "last" {
			t.Fatalf("err=%v wrote %q, want the last batch and no error", err, writer.got)
		}
	})
	t.Run("empty EOF", func(t *testing.T) {
		b := New()
		defer b.Release()
		writer := &collectWriter{}
		err := CopyFirstTimeout(&lastBatchReader{mb: MultiBuffer{b}}, writer, time.Second)
		if err != nil || writer.got != "" || b.Cap() != 0 {
			t.Fatalf("err=%v wrote %q kept capacity %d", err, writer.got, b.Cap())
		}
	})
	t.Run("empty without an error", func(t *testing.T) {
		b := New()
		defer b.Release()
		err := CopyFirstTimeout(&emptyFirstReader{mb: MultiBuffer{b}}, failingWriter{errors.New("an empty batch was written")}, time.Second)
		if err != nil || b.Cap() != 0 {
			t.Fatalf("err=%v kept capacity %d", err, b.Cap())
		}
	})
	t.Run("timeout", func(t *testing.T) {
		if err := CopyFirstTimeout(timeoutReader{}, &collectWriter{}, time.Millisecond); err != ErrReadTimeout {
			t.Fatalf("err=%v, want ErrReadTimeout", err)
		}
	})
	t.Run("write error with EOF", func(t *testing.T) {
		rejected := fmt.Errorf("upload rejected: %w", io.EOF)
		err := CopyFirstTimeout(&lastBatchReader{mb: MultiBuffer{FromBytes([]byte("last"))}}, failingWriter{rejected}, time.Second)
		if err != rejected || IsReadError(err) {
			t.Fatalf("err=%v, want the write error", err)
		}
	})
}
