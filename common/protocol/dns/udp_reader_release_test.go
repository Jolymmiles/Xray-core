package dns_test

import (
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	. "github.com/xtls/xray-core/common/protocol/dns"
)

// lastBatchReader returns its batch together with EOF, as a buf.Reader may
// (docs/FORK.md); the readers the DNS proxy has today, a pipe, the sniff
// cache and buf.DatagramReader, return no data with an error.
type lastBatchReader struct{ mb buf.MultiBuffer }

func (r *lastBatchReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := r.mb
	r.mb = nil
	return mb, io.EOF
}

// A UDP reader whose refill gets a batch with an error returns the error
// and the batch to the pool (docs/FORK.md); upstream left it to the garbage
// collector.
func TestUDPReaderReleasesABatchReadWithAnError(t *testing.T) {
	b := buf.New()
	defer b.Release()
	if _, err := b.WriteString("query"); err != nil {
		t.Fatal(err)
	}
	reader := &UDPReader{Reader: &lastBatchReader{mb: buf.MultiBuffer{b}}}
	if m, err := reader.ReadMessage(); err != io.EOF || m != nil || b.Cap() != 0 {
		t.Fatalf("ReadMessage() = %v, %v and the batch keeps capacity %d, want io.EOF and the batch released", m, err, b.Cap())
	}
}
