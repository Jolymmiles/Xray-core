//go:build linux

package proxy

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/sys/unix"
)

// spliceTestChunk is far above the part that one splice moves (spliceChunk). A
// part of its size or more would wait for the end of this test's transfer and
// fail it.
const spliceTestChunk = 1 << 20

// spliceProgressCounter reports once it has counted a whole splice chunk.
type spliceProgressCounter struct {
	value atomic.Int64
	moved chan struct{}
}

func (c *spliceProgressCounter) Value() int64      { return c.value.Load() }
func (c *spliceProgressCounter) Set(v int64) int64 { return c.value.Swap(v) }
func (c *spliceProgressCounter) Add(delta int64) int64 {
	total := c.value.Add(delta)
	if total >= spliceTestChunk {
		select {
		case c.moved <- struct{}{}:
		default:
		}
	}
	return total - delta
}

func spliceTestTCPPair(t testing.TB) (client, server net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err = net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err = listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	deadline := time.Now().Add(10 * time.Second)
	for _, conn := range []net.Conn{client, server} {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	return client, server
}

// The splice copy counts the outbound, inbound and user traffic per chunk
// (upstream 300ad019), so the stats of a long transfer move before it ends.
func TestSpliceCopyCountsTrafficBeforeTheEnd(t *testing.T) {
	source, readerConn := spliceTestTCPPair(t)
	writerConn, sink := spliceTestTCPPair(t)

	ctx := session.ContextWithInbound(t.Context(), &session.Inbound{CanSpliceCopy: 1})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})
	timer := signal.CancelAfterInactivity(ctx, func() {}, time.Minute)
	defer timer.SetTimeout(0)

	var counters [3]spliceProgressCounter // outbound, inbound, user
	for i := range counters {
		counters[i].moved = make(chan struct{}, 1)
	}
	copied := make(chan error, 1)
	go func() {
		copied <- CopyRawConnIfExist(ctx,
			&stat.CounterConnection{Connection: readerConn, ReadCounter: &counters[0]},
			&stat.CounterConnection{Connection: writerConn, WriteCounter: &counters[1]},
			&buf.SizeStatWriter{Counter: &counters[2], Writer: buf.NewWriter(writerConn)},
			timer, nil)
	}()

	// One byte more than a chunk: the copy cannot end before the source closes.
	const size = spliceTestChunk + 1
	written := make(chan error, 1)
	go func() {
		_, err := source.Write(make([]byte, size))
		written <- err
	}()
	if _, err := io.CopyN(io.Discard, sink, size); err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	for i := range counters {
		select {
		case <-counters[i].moved:
		case <-time.After(5 * time.Second):
			t.Fatalf("counter %d stayed at %d while the source was open", i, counters[i].Value())
		}
	}

	_ = source.Close()
	if err := <-copied; err != nil {
		t.Fatal(err)
	}
	for i := range counters {
		if got := counters[i].Value(); got != size {
			t.Fatalf("counter %d = %d after the end, want %d", i, got, size)
		}
	}
}

// A part of the copy ends with a whole segment of the receiving connection.
func TestSpliceMovesWholeSegments(t *testing.T) {
	for _, mss := range []int{0, 536, 1460} {
		_, writerConn := spliceTestTCPPair(t)
		target := writerConn.(*net.TCPConn)
		raw, err := target.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if err := raw.Control(func(fd uintptr) {
			if mss > 0 {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, mss)
			}
			if err == nil {
				mss, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err != nil {
			t.Fatal(err)
		}
		chunk := int(wholeSegments(target))
		if chunk%mss != 0 || chunk > spliceChunk || chunk <= spliceChunk-mss {
			t.Fatalf("wholeSegments() = %d with segments of %d", chunk, mss)
		}
	}
}

// BenchmarkCopyRawConn copies a GiB-scale stream between two sockets, once
// through splice(2) and once through the process.
func BenchmarkCopyRawConn(b *testing.B) {
	for _, mode := range []struct {
		name   string
		splice int
	}{{"splice", 1}, {"readv", 3}} {
		b.Run(mode.name, func(b *testing.B) {
			source, readerConn := spliceTestTCPPair(b)
			writerConn, sink := spliceTestTCPPair(b)
			for _, conn := range []net.Conn{source, readerConn, writerConn, sink} {
				_ = conn.SetDeadline(time.Time{})
			}
			ctx := session.ContextWithInbound(b.Context(), &session.Inbound{CanSpliceCopy: mode.splice})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})
			timer := signal.CancelAfterInactivity(ctx, func() {}, time.Minute)
			defer timer.SetTimeout(0)
			copied := make(chan error, 1)
			go func() {
				copied <- CopyRawConnIfExist(ctx, readerConn, writerConn, buf.NewWriter(writerConn), timer, nil)
			}()
			part := make([]byte, 256<<10)
			received := make([]byte, len(part))
			b.SetBytes(int64(len(part)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := source.Write(part); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(sink, received); err != nil {
					b.Fatal(err)
				}
			}
			_ = source.Close()
			if err := <-copied; err != nil {
				b.Fatal(err)
			}
		})
	}
}
