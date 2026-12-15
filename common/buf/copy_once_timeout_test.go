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
