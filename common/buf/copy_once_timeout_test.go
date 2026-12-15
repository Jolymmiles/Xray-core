package buf_test

import (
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
