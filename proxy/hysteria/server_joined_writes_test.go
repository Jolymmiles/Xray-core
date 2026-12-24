package hysteria

import (
	"bytes"
	"errors"
	stdnet "net"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

type recordingConn struct {
	stdnet.Conn
	bytes.Buffer
	writes []int
	fails  int // the write that fails, counted from 1
}

var errWrite = errors.New("the stream is gone")

func (c *recordingConn) Read(p []byte) (int, error) { return c.Buffer.Read(p) }
func (c *recordingConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, len(p))
	if len(c.writes) == c.fails {
		return 0, errWrite
	}
	return c.Buffer.Write(p)
}

// A write to a QUIC stream waits until its data is in packets, so buffers go
// together, in blocks of a bounded size.
func TestServerWritesBuffersTogether(t *testing.T) {
	const block = 65536
	for _, tt := range []struct {
		buffers []int
		writes  []int
	}{
		{nil, nil},
		{[]int{0, 0}, nil},
		{[]int{0, 1, 0}, []int{1}},
		{[]int{1}, []int{1}},
		{[]int{8192}, []int{8192}},
		{[]int{8192, 8192, 1}, []int{16385}},
		{slices.Repeat([]int{8192}, 8), []int{block}},
		{append(slices.Repeat([]int{8192}, 8), 1), []int{block, 1}},
		{slices.Repeat([]int{8192}, 25), []int{block, block, block, 8192}},
		{[]int{1, 3 * block, 1}, []int{block, block, block, 2}}, // a buffer longer than a block
	} {
		var mb buf.MultiBuffer
		var payload []byte
		for i, size := range tt.buffers {
			b := buf.NewWithSize(int32(size))
			for j := range size {
				b.WriteByte(byte(i + j*7))
			}
			payload = append(payload, b.Bytes()...)
			mb = append(mb, b)
		}
		conn := &recordingConn{}
		if err := newServerStreamWriter(conn).WriteMultiBuffer(mb); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(conn.writes, tt.writes) {
			t.Errorf("buffers of %v went as writes of %v, want %v", tt.buffers, conn.writes, tt.writes)
		}
		if !bytes.Equal(conn.Bytes(), payload) {
			t.Errorf("buffers of %v arrived changed", tt.buffers)
		}
	}
}

// A write that fails ends the MultiBuffer: its error comes back, nothing is
// written after it, and every buffer is released.
func TestServerReleasesBuffersOfAFailedWrite(t *testing.T) {
	for _, fails := range []int{1, 2} {
		var buffers []*buf.Buffer
		for range 20 {
			b := buf.New()
			b.Extend(buf.Size)
			buffers = append(buffers, b)
		}
		conn := &recordingConn{fails: fails}
		if err := newServerStreamWriter(conn).WriteMultiBuffer(slices.Clone(buffers)); !errors.Is(err, errWrite) {
			t.Errorf("write %d failed, the writer returned %v", fails, err)
		}
		if len(conn.writes) != fails {
			t.Errorf("%d writes, although write %d failed", len(conn.writes), fails)
		}
		for i, b := range buffers {
			if b.Cap() != 0 {
				t.Errorf("write %d failed, buffer %d was not released", fails, i)
			}
		}
	}
}
