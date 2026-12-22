package dispatcher

import (
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// gatedSource returns its batch with EOF once finish is closed.
type gatedSource struct {
	finish chan struct{}
	b      *buf.Buffer
}

func (r gatedSource) ReadMultiBuffer() (buf.MultiBuffer, error) {
	<-r.finish
	return buf.MultiBuffer{r.b}, io.EOF
}

// Interrupting the sniff cache abandons a read that the sniffing timeout
// left pending (docs/FORK.md): on a missing route or a setup error no
// outbound ever reads it, and the batch it returns late goes back to the
// pool.
func TestSniffCacheInterruptAbandonsAPendingRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := gatedSource{make(chan struct{}), buf.New()}
		if _, err := source.b.WriteString("late"); err != nil {
			t.Fatal(err)
		}
		cache := newCachedReader(&buf.TimeoutWrapperReader{Reader: source})
		if _, err := cache.Cache(200 * time.Millisecond); err != buf.ErrReadTimeout {
			t.Fatalf("Cache() = %v, want a timeout", err)
		}
		cache.Interrupt()
		close(source.finish)
		synctest.Wait()
		if source.b.Cap() != 0 {
			t.Errorf("the late batch keeps %d bytes of capacity, want it returned to the pool", source.b.Cap())
		}
	})
}
