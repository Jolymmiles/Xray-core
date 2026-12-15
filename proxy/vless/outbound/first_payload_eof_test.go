package outbound

import (
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

type eofDirectEOF struct{ again atomic.Bool }

func (r *eofDirectEOF) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{buf.FromBytes([]byte("last"))}, io.EOF
}

func (r *eofDirectEOF) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.again.Store(true)
	return nil, fmt.Errorf("read past EOF")
}

// A direct VLESS request whose first read returns its last payload with EOF
// sends the header and that payload and ends without another read
// (docs/FORK.md).
func TestDirectRequestEndsWithAFirstPayloadReadWithEOF(t *testing.T) {
	v := newTestpreInstance(t)
	synctest.Test(t, func(t *testing.T) {
		r := new(eofDirectEOF)
		f, _ := startFirstPayloadRequest(t, v, "", false, func(buf.Reader) buf.Reader { return r })
		defer f.closeConn()
		synctest.Wait()
		if r.again.Load() {
			select {
			case err := <-f.processed:
				t.Fatalf("reread with %d wire bytes, result=%v", len(f.peer.bytes()), err)
			case <-time.After(time.Second):
				t.Fatal("reread after EOF")
			}
		}
	})
}
