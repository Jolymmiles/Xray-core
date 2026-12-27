package hysteria

import (
	"bytes"
	"errors"
	"io"
	stdnet "net"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

// uploadConn is a stream that has received data and then ends with end. It
// records the calls: the length asked for by Read, 0 for a Peek.
type uploadConn struct {
	stdnet.Conn
	data  []byte
	end   error
	calls []int
}

func (c *uploadConn) Peek(p []byte) (int, error) {
	c.calls = append(c.calls, 0)
	if len(c.data) == 0 {
		return 0, c.end
	}
	return copy(p, c.data), nil
}

func (c *uploadConn) Read(p []byte) (int, error) {
	c.calls = append(c.calls, len(p))
	if len(c.data) == 0 {
		return 0, c.end
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	return n, nil
}

// Each read of a QUIC stream takes its lock and may announce new credit, so an
// upload is read in blocks. The block is taken after the wait for data: a
// stream that is silent holds none.
func TestServerReadsUploadsInBlocks(t *testing.T) {
	const block = 65536
	reset := errors.New("reset by the client")
	for _, tt := range []struct {
		size  int
		end   error
		reads []int32 // what the reader hands on
	}{
		{0, io.EOF, nil},
		{1, io.EOF, []int32{1}},
		{buf.Size + 1, io.EOF, []int32{buf.Size + 1}},
		{block, reset, []int32{block}},
		{2*block + 5, reset, []int32{block, block, 5}},
	} {
		payload := make([]byte, tt.size)
		for i := range payload {
			payload[i] = byte(i * 7)
		}
		conn := &uploadConn{data: payload, end: tt.end}
		reader := newServerStreamReader(conn, conn)
		var got []byte
		var reads []int32
		for {
			mb, err := reader.ReadMultiBuffer()
			for _, b := range mb {
				if b == nil {
					continue
				}
				if b.Cap() > buf.Size {
					t.Errorf("a buffer of %d bytes, longer than others expect", b.Cap())
				}
				got = append(got, b.Bytes()...)
			}
			if n := mb.Len(); n > 0 {
				reads = append(reads, n)
			}
			buf.ReleaseMulti(mb)
			if err != nil {
				if !errors.Is(err, tt.end) {
					t.Errorf("%d bytes: the stream ended with %v, want %v", tt.size, err, tt.end)
				}
				break
			}
		}
		if !slices.Equal(reads, tt.reads) || !bytes.Equal(got, payload) {
			t.Errorf("%d bytes were read as %v, want %v, same bytes: %v", tt.size, reads, tt.reads, bytes.Equal(got, payload))
		}
		if want := slices.Repeat([]int{0, block}, len(tt.reads)+1); !slices.Equal(conn.calls, want) {
			t.Errorf("%d bytes took the calls %v, want %v", tt.size, conn.calls, want)
		}
	}
}
