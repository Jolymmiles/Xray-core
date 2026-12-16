package outbound

import (
	"bytes"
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
// sends the header and that payload, ends its upload without another read,
// and still waits for the response (docs/FORK.md): an upload error instead
// of the clean end would have ended Process at once.
func TestDirectRequestEndsWithAFirstPayloadReadWithEOF(t *testing.T) {
	v := newTestpreInstance(t)
	synctest.Test(t, func(t *testing.T) {
		r := new(eofDirectEOF)
		f, id := startFirstPayloadRequest(t, v, "", false, func(buf.Reader) buf.Reader { return r })
		// Every exit, a failed assertion too, ends the exchange.
		defer func() {
			f.closeConn()
			<-f.processed
			<-f.peer.done
		}()
		synctest.Wait()
		select {
		case err := <-f.processed:
			f.processed <- err // for the deferred cleanup
			t.Fatalf("Process returned %v before the response, want it to wait for one", err)
		default:
		}
		if r.again.Load() {
			t.Fatal("the request read its input again after EOF")
		}
		got := f.peer.bytes()
		if len(got) < 17 || !bytes.Equal(got[1:17], id.Bytes()) || !bytes.HasSuffix(got, []byte("last")) {
			t.Fatalf("the peer got %x, want the VLESS header and the payload", got)
		}
	})
}
