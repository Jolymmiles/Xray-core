package dispatcher

import (
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

type terminalBatchReader struct{ b *buf.Buffer }

func (r terminalBatchReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{r.b}, io.EOF
}
func (r terminalBatchReader) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }

// A batch that a sniffing read returns with EOF stays in the cache, and the
// outbound reads it (docs/FORK.md); Cache dropped it, unreleased.
func TestSniffCacheKeepsABatchReadWithEOF(t *testing.T) {
	b := buf.New()
	if _, err := b.WriteString("last"); err != nil {
		t.Fatal(err)
	}
	c := newCachedReader(terminalBatchReader{b})
	p, err := c.Cache(time.Second)
	mb, readErr := c.ReadMultiBuffer()
	if mb.String() != "last" {
		t.Errorf("cache=%q error=%v downstream=%q error=%v input capacity=%d", p, err, mb.String(), readErr, b.Cap())
		b.Release()
	}
	buf.ReleaseMulti(mb)
}
