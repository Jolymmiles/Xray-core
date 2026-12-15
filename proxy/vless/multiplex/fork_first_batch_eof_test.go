package multiplex

import (
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// timedLast returns its only batch together with EOF from the timed first
// read, as TimeoutWrapperReader does when both arrive at once.
type timedLast struct{ b *buf.Buffer }

func (r timedLast) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }
func (r timedLast) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{r.b}, io.EOF
}

// The first payload that arrives with EOF goes out in the NEW frame and the
// session ends normally (docs/FORK.md); it was dropped and the session
// ended with a failed END.
func TestForkClientSendsAFirstBatchReadWithEOF(t *testing.T) {
	pool, cs := testPool(t, ClientStrategy{})
	b := buf.New()
	if _, err := b.WriteString("last"); err != nil {
		t.Fatal(err)
	}
	done := dispatchSession(t, pool, &buf.Link{Reader: timedLast{b}, Writer: buf.Discard})
	c := receiveCarrier(t, cs)
	defer c.cancel()
	frames := serveFrames(c)
	f := nextFrame(t, frames, "first")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dispatch blocked")
	}
	if f.meta.SessionStatus != SessionStatusNew || f.data != "last" {
		t.Fatalf("first status=%d option=%d payload=%q buffer left=%d", f.meta.SessionStatus, f.meta.Option, f.data, b.Len())
	}
}
