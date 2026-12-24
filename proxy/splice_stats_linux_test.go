//go:build linux

package proxy

import (
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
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
		inboundConn := &stat.CounterConnection{Connection: writerConn, WriteCounter: &counters[1]}
		copied <- CopyRawConnIfExist(ctx,
			&stat.CounterConnection{Connection: readerConn, ReadCounter: &counters[0]}, inboundConn,
			&buf.SizeStatWriter{Counter: &counters[2], Writer: buf.NewWriter(inboundConn)},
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
	for _, limit := range []int{536, 1460} {
		// The segment size is agreed on in the handshake, so the limit has to
		// be on the listener.
		var controlErr error
		config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
			return errors.Join(raw.Control(func(fd uintptr) {
				controlErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, limit)
			}), controlErr)
		}}
		listener, err := config.Listen(t.Context(), "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		client, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		accepted, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer accepted.Close()
		target := accepted.(*net.TCPConn)
		raw, err := target.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		mss := 0
		if err := errors.Join(raw.Control(func(fd uintptr) {
			mss, controlErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG)
		}), controlErr); err != nil {
			t.Fatal(err)
		}
		if mss <= 0 || mss > limit || spliceChunk%mss == 0 {
			t.Fatalf("segments of %d bytes prove nothing", mss)
		}
		if chunk := int(wholeSegments(target)); chunk%mss != 0 || chunk > spliceChunk || chunk <= spliceChunk-mss {
			t.Fatalf("wholeSegments() = %d with segments of %d", chunk, mss)
		}
	}
}

// spliceQueued itself moves the stream, in parts that a slow receiver takes
// before the activity timers end. It leaves the rest to a plain copy that hides
// a splice that does nothing, so no test of the whole copy would notice.
func TestSpliceQueuedMovesTheStreamInParts(t *testing.T) {
	const size, limit = 1 << 20, 64 << 10
	source, readerConn := spliceTestTCPPair(t)
	writerConn, sink := spliceTestTCPPair(t)
	reader := readerConn.(*net.TCPConn)
	if err := reader.SetReadBuffer(4 * limit); err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		_, err := source.Write(make([]byte, size))
		written <- errors.Join(err, source.Close())
	}()
	raw, err := reader.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	// With more than one part queued only the limit keeps a part small.
	for deadline, queued := time.Now().Add(5*time.Second), int64(0); queued < 2*limit; time.Sleep(time.Millisecond) {
		var ioctlErr error
		if err := errors.Join(raw.Control(func(fd uintptr) {
			var size int
			size, ioctlErr = unix.IoctlGetInt(int(fd), unix.SIOCINQ)
			queued = int64(size)
		}), ioctlErr); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d bytes were queued", queued)
		}
	}
	received := make(chan error, 1)
	go func() {
		_, err := io.CopyN(io.Discard, sink, size)
		received <- err
	}()
	var total, largest int64
	if err := spliceQueued(writerConn.(*net.TCPConn), reader, func(n int64) {
		total += n
		largest = max(largest, n)
	}, func() {}); err != nil {
		t.Fatal(err)
	}
	if total != size || largest > limit {
		t.Fatalf("spliced %d of %d bytes, at most %d at once; the limit is %d", total, size, largest, limit)
	}
	if err := errors.Join(<-written, <-received); err != nil {
		t.Fatal(err)
	}
}

// A signal that interrupts the poll does not make an empty socket readable. Go
// sends SIGURG to its own threads, and one of them would end the splice of a
// connection for good.
func TestSpliceWaitsOnAfterASignal(t *testing.T) {
	_, readerConn := spliceTestTCPPair(t)
	raw, err := readerConn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	thread := unix.Gettid()
	stop := make(chan struct{})
	var signals sync.WaitGroup
	unsent := make([]error, 2)
	for i := range unsent {
		signals.Go(func() {
			for unsent[i] == nil {
				select {
				case <-stop:
					return
				default:
					unsent[i] = unix.Tgkill(unix.Getpid(), thread, unix.SIGURG)
				}
			}
		})
	}
	defer func() {
		close(stop)
		signals.Wait()
		if err := errors.Join(unsent...); err != nil {
			t.Errorf("the thread got no signal: %v", err)
		}
	}()
	var queue tcpQueue
	looks := 0
	if err := raw.Control(func(fd uintptr) {
		for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); looks++ {
			if queue.lookOnce(fd) {
				t.Errorf("look %d took the empty socket for readable", looks)
				return
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
}

// BenchmarkCopyRawConn copies a stream between two sockets, once through
// splice(2) and once through the process.
func BenchmarkCopyRawConn(b *testing.B) {
	for _, mode := range []struct {
		name   string
		splice int
	}{{"splice", 1}, {"readv", 3}} {
		b.Run(mode.name, func(b *testing.B) {
			source, readerConn := spliceTestTCPPair(b)
			writerConn, sink := spliceTestTCPPair(b)
			for _, conn := range []net.Conn{source, readerConn, writerConn, sink} {
				_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
			}
			ctx := session.ContextWithInbound(b.Context(), &session.Inbound{CanSpliceCopy: mode.splice})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})
			timer := signal.CancelAfterInactivity(ctx, func() {}, 5*time.Minute)
			defer timer.SetTimeout(0)
			var running sync.WaitGroup
			var closing atomic.Bool
			running.Go(func() {
				err := CopyRawConnIfExist(ctx, readerConn, writerConn, buf.NewWriter(writerConn), timer, nil)
				if !closing.Load() {
					b.Errorf("the copy ended early: %v", err)
					_ = sink.Close() // the benchmark waits in a read of it
				}
			})
			// The source never waits for the reader of the sink, or both would
			// wait forever once the buffers between them are full.
			running.Go(func() {
				for part := make([]byte, 256<<10); ; {
					if _, err := source.Write(part); err != nil {
						return
					}
				}
			})
			received := make([]byte, 256<<10)
			b.SetBytes(int64(len(received)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := io.ReadFull(sink, received); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			closing.Store(true)
			for _, conn := range []net.Conn{source, readerConn, writerConn, sink} {
				_ = conn.Close()
			}
			running.Wait()
		})
	}
}
