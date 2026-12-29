package buf_test

import (
	"crypto/tls"
	"errors"
	"io"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

type immediateReader struct {
	payload MultiBuffer
}

func (r *immediateReader) ReadMultiBuffer() (MultiBuffer, error) {
	return r.payload, nil
}

type controlledReader struct {
	result <-chan MultiBuffer
}

func (r *controlledReader) ReadMultiBuffer() (MultiBuffer, error) {
	return <-r.result, nil
}

func TestTimeoutWrapperReaderReadyReadDoesNotRetainDeadlineWork(t *testing.T) {
	payload := MultiBuffer{FromBytes([]byte("ready"))}
	reader := &TimeoutWrapperReader{Reader: &immediateReader{payload: payload}}

	const reads = 32
	baseline := runtime.NumGoroutine()
	for range reads {
		got, err := reader.ReadMultiBufferTimeout(time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if got.String() != "ready" {
			t.Fatalf("read payload = %q, want ready", got.String())
		}
	}
	runtime.Gosched()

	if retained := runtime.NumGoroutine() - baseline; retained > 4 {
		t.Fatalf("ready reads retained %d background goroutines, want at most 4", retained)
	}
}

func TestTimeoutWrapperReaderTimeoutPreservesPendingRead(t *testing.T) {
	results := make(chan MultiBuffer, 1)
	reader := &TimeoutWrapperReader{Reader: &controlledReader{result: results}}

	// a timeout is reported as pipe.Reader reports it (upstream #7327)
	got, err := reader.ReadMultiBufferTimeout(time.Millisecond)
	if err != ErrReadTimeout {
		t.Fatalf("timed-out read error = %v, want ErrReadTimeout", err)
	}
	if !got.IsEmpty() {
		t.Fatalf("timed-out read returned %q, want no payload", got.String())
	}

	results <- MultiBuffer{FromBytes([]byte("after-timeout"))}
	got, err = reader.ReadMultiBufferTimeout(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != "after-timeout" {
		t.Fatalf("pending read payload = %q, want after-timeout", got.String())
	}
}

func BenchmarkTimeoutWrapperReaderReady(b *testing.B) {
	payload := MultiBuffer{FromBytes([]byte("ready"))}
	reader := &TimeoutWrapperReader{Reader: &immediateReader{payload: payload}}

	b.ReportAllocs()
	for b.Loop() {
		got, err := reader.ReadMultiBufferTimeout(10 * time.Millisecond)
		if err != nil {
			b.Fatal(err)
		}
		if got.IsEmpty() {
			got, err = reader.ReadMultiBuffer()
			if err != nil {
				b.Fatal(err)
			}
		}
		if got.String() != "ready" {
			b.Fatalf("read payload = %q, want ready", got.String())
		}
	}
}

// benchmarkCounter is a stats counter for one goroutine.
type benchmarkCounter int64

func (c *benchmarkCounter) Value() int64 { return int64(*c) }
func (c *benchmarkCounter) Set(v int64) int64 {
	old := *c
	*c = benchmarkCounter(v)
	return int64(old)
}

func (c *benchmarkCounter) Add(v int64) int64 {
	old := *c
	*c += benchmarkCounter(v)
	return int64(old)
}

// BenchmarkTimeoutWrapperReaderReadMultiBuffer measures a read without a
// deadline, which the dispatcher's links take for every batch, from a reader
// with a batch ready: the wrapper's own cost, with and without a counter.
// One op is one batch returned.
func BenchmarkTimeoutWrapperReaderReadMultiBuffer(b *testing.B) {
	for _, c := range []struct {
		name    string
		counted bool
	}{
		{"plain", false},
		{"counted", true},
	} {
		b.Run(c.name, func(b *testing.B) {
			payload := MultiBuffer{FromBytes([]byte("ready"))}
			reader := &TimeoutWrapperReader{Reader: &immediateReader{payload: payload}}
			if c.counted {
				reader.Counter = new(benchmarkCounter)
			}
			b.ReportAllocs()
			for b.Loop() {
				got, err := reader.ReadMultiBuffer()
				if err != nil || got.Len() != 5 {
					b.Fatalf("read %d bytes, want 5: %v", got.Len(), err)
				}
			}
		})
	}
}

func TestWriterCreation(t *testing.T) {
	tcpServer := tcp.Server{}
	dest, err := tcpServer.Start()
	if err != nil {
		t.Fatal("failed to start tcp server: ", err)
	}
	defer tcpServer.Close()

	conn, err := net.Dial("tcp", dest.NetAddr())
	if err != nil {
		t.Fatal("failed to dial a TCP connection: ", err)
	}
	defer conn.Close()

	{
		writer := NewWriter(conn)
		if _, ok := writer.(*BufferToBytesWriter); !ok {
			t.Fatal("writer is not a BufferToBytesWriter")
		}

		writer2 := NewWriter(writer.(io.Writer))
		if writer2 != writer {
			t.Fatal("writer is not reused")
		}
	}

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
	})
	defer tlsConn.Close()

	{
		writer := NewWriter(tlsConn)
		if _, ok := writer.(*SequentialWriter); !ok {
			t.Fatal("writer is not a SequentialWriter")
		}
	}
}

// A reader abandoned with a read pending releases what that read returns:
// nobody is left to take it.
func TestTimeoutWrapperReaderAbandonReleasesPendingRead(t *testing.T) {
	for name, end := range map[string]func(*TimeoutWrapperReader){
		"Abandon": (*TimeoutWrapperReader).Abandon,
		"Close":   func(r *TimeoutWrapperReader) { common.Must(r.Close()) },
	} {
		t.Run(name, func(t *testing.T) { testPendingReadIsReleased(t, end) })
	}
}

func testPendingReadIsReleased(t *testing.T, end func(*TimeoutWrapperReader)) {
	synctest.Test(t, func(t *testing.T) {
		results := make(chan MultiBuffer)
		reader := &TimeoutWrapperReader{Reader: &controlledReader{result: results}}
		if got, _ := reader.ReadMultiBufferTimeout(time.Millisecond); !got.IsEmpty() {
			t.Fatalf("timed-out read returned %q, want no payload", got.String())
		}

		end(reader)
		b := New()
		b.WriteString("late")
		results <- MultiBuffer{b}
		synctest.Wait()
		if b.Len() != 0 {
			t.Fatal("the read that ended after it was given up kept its buffer")
		}
	})
}

// A read that ended before Abandon is released by Abandon itself.
func TestTimeoutWrapperReaderAbandonReleasesFinishedRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		results := make(chan MultiBuffer)
		reader := &TimeoutWrapperReader{Reader: &controlledReader{result: results}}
		if got, _ := reader.ReadMultiBufferTimeout(time.Millisecond); !got.IsEmpty() {
			t.Fatalf("timed-out read returned %q, want no payload", got.String())
		}
		b := New()
		b.WriteString("done")
		results <- MultiBuffer{b}
		synctest.Wait()
		if b.Len() == 0 {
			t.Fatal("the read released its buffer before Abandon")
		}

		reader.Abandon()
		if b.Len() != 0 {
			t.Fatal("Abandon left the finished read's buffer")
		}
	})
}

// Abandon may run while the owner's goroutine reads: a reader whose owner
// stops it from another goroutine, as the sniff cache's Interrupt does while
// an outbound copy may still read, does not race (run with -race).
func TestTimeoutWrapperAbandonsWhileItIsRead(t *testing.T) {
	source := MultiBufferContainer{}
	for range 64 {
		b := New()
		b.WriteString("x")
		source.MultiBuffer = append(source.MultiBuffer, MultiBuffer{b}...)
	}
	wrapper := &TimeoutWrapperReader{Reader: &onePerRead{&source}}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			mb, err := wrapper.ReadMultiBufferTimeout(time.Millisecond)
			ReleaseMulti(mb)
			if err != nil && err != ErrReadTimeout {
				return
			}
		}
	}()
	wrapper.Abandon()
	<-finished
}

// onePerRead hands on one buffer a read, then io.EOF.
type onePerRead struct{ source *MultiBufferContainer }

func (r *onePerRead) ReadMultiBuffer() (MultiBuffer, error) {
	if r.source.MultiBuffer.IsEmpty() {
		return nil, io.EOF
	}
	rest, b := SplitFirst(r.source.MultiBuffer)
	r.source.MultiBuffer = rest
	return MultiBuffer{b}, nil
}

// gatedReader returns its batch once gate is closed, then the batch after.
type gatedReader struct {
	gate  chan struct{}
	reads atomic.Int32
}

func (r *gatedReader) ReadMultiBuffer() (MultiBuffer, error) {
	if r.reads.Add(1) == 1 {
		<-r.gate
		b := New()
		b.WriteString("pending")
		return MultiBuffer{b}, nil
	}
	b := New()
	b.WriteString("later")
	return MultiBuffer{b}, nil
}

// A read waiting on the pending read when the owner abandons the wrapper
// ends with an error: it returned an empty success, and the copy read on and
// forwarded the next batch with the pending one missing (docs/FORK.md).
func TestTimeoutWrapperEndsTheReadsAfterAbandon(t *testing.T) {
	source := &gatedReader{gate: make(chan struct{})}
	wrapper := &TimeoutWrapperReader{Reader: source}
	if _, err := wrapper.ReadMultiBufferTimeout(time.Millisecond); err != ErrReadTimeout {
		t.Fatalf("first read: %v, want a timeout", err)
	}
	waiting := make(chan error, 1)
	go func() {
		mb, err := wrapper.ReadMultiBuffer()
		ReleaseMulti(mb)
		waiting <- err
	}()
	wrapper.Abandon()
	close(source.gate)
	if err := <-waiting; err == nil || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("the read waiting on the pending one: %v, want the end", err)
	}
	mb, err := wrapper.ReadMultiBuffer()
	ReleaseMulti(mb)
	if err == nil || source.reads.Load() != 1 {
		t.Fatalf("a read after Abandon: %v after %d source reads, want the end without reading", err, source.reads.Load())
	}
}

// Every read that starts after Abandon while the abandoned read still waits
// on its source ends at once with the end of the input: a timed one does not
// time out as if it could retry, and an untimed one does not wait for the
// source (docs/FORK.md).
func TestTimeoutWrapperReadsStartedAfterAbandonEndAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &gatedReader{gate: make(chan struct{})}
		defer close(source.gate)
		wrapper := &TimeoutWrapperReader{Reader: source}
		if _, err := wrapper.ReadMultiBufferTimeout(time.Millisecond); err != ErrReadTimeout {
			t.Fatalf("first read: %v, want a timeout", err)
		}
		wrapper.Abandon()
		if _, err := wrapper.ReadMultiBufferTimeout(time.Hour); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("a timed read after Abandon: %v, want the end", err)
		}
		ended := make(chan error, 1)
		go func() {
			_, err := wrapper.ReadMultiBuffer()
			ended <- err
		}()
		synctest.Wait()
		select {
		case err := <-ended:
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("a read after Abandon: %v, want the end", err)
			}
		default:
			t.Fatal("a read after Abandon waits on the abandoned source")
		}
	})
}

// common.Interrupt abandons a wrapper that sits on a link without a sniff
// cache, so the read its timeout left pending goes back to the pool when the
// outbound handler ends the link (docs/FORK.md).
func TestTimeoutWrapperInterruptAbandonsAPendingRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		late := New()
		late.WriteString("late")
		wrapper := &TimeoutWrapperReader{Reader: &blockingOnce{gate: gate, b: late}}
		if _, err := wrapper.ReadMultiBufferTimeout(time.Millisecond); err != ErrReadTimeout {
			t.Fatalf("first read: %v, want a timeout", err)
		}
		common.Interrupt(wrapper)
		close(gate)
		synctest.Wait()
		if late.Cap() != 0 {
			t.Fatalf("the late batch keeps %d bytes of capacity, want it returned to the pool", late.Cap())
		}
	})
}

type blockingOnce struct {
	gate chan struct{}
	b    *Buffer
}

func (r *blockingOnce) ReadMultiBuffer() (MultiBuffer, error) {
	<-r.gate
	return MultiBuffer{r.b}, nil
}

// A read already waiting on the pending one when Abandon runs, timed or
// not, ends at once with the end of the input instead of waiting for the
// source (docs/FORK.md): the stop channel wakes it.
func TestTimeoutWrapperEndsAWaitingReadOnAbandon(t *testing.T) {
	for _, timed := range []bool{false, true} {
		t.Run(map[bool]string{false: "untimed", true: "timed"}[timed], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				source := &gatedReader{gate: make(chan struct{})}
				defer close(source.gate)
				wrapper := &TimeoutWrapperReader{Reader: source}
				if _, err := wrapper.ReadMultiBufferTimeout(time.Millisecond); err != ErrReadTimeout {
					t.Fatalf("first read: %v, want a timeout", err)
				}
				ended := make(chan error, 1)
				go func() {
					var mb MultiBuffer
					var err error
					if timed {
						mb, err = wrapper.ReadMultiBufferTimeout(time.Hour)
					} else {
						mb, err = wrapper.ReadMultiBuffer()
					}
					ReleaseMulti(mb)
					ended <- err
				}()
				synctest.Wait() // the read now waits on the pending one
				wrapper.Abandon()
				synctest.Wait()
				select {
				case err := <-ended:
					if !errors.Is(err, io.ErrClosedPipe) {
						t.Fatalf("the waiting read: %v, want the end", err)
					}
				default:
					t.Fatal("a read waiting on the pending one still waits on the source after Abandon")
				}
			})
		})
	}
}

// A read that passed its abandon check just before Abandon can find the
// pending read done and the stop channel closed at once, and its select may
// take the pending read: that read was released by its producer, so take
// reports the end instead of an empty success that would let the next batch
// follow with this one missing (docs/FORK.md).
func TestTimeoutWrapperTakesNoReleasedReadAfterAbandon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := &gatedReader{gate: make(chan struct{})}
		wrapper := &TimeoutWrapperReader{Reader: source}
		if _, err := wrapper.ReadMultiBufferTimeout(time.Millisecond); err != ErrReadTimeout {
			t.Fatalf("first read: %v, want a timeout", err)
		}
		wrapper.Abandon()
		close(source.gate)
		synctest.Wait() // the pending read has ended and released its batch
		mb, err := wrapper.TakeForTest()
		ReleaseMulti(mb)
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("taking the released read: %d bytes and %v, want the end", mb.Len(), err)
		}
	})
}

// countingSource counts its reads and blocks each until gate is closed.
type countingSource struct {
	gate  chan struct{}
	reads atomic.Int32
}

func (r *countingSource) ReadMultiBuffer() (MultiBuffer, error) {
	r.reads.Add(1)
	<-r.gate
	return nil, io.EOF
}

// After an Abandon that found no read pending, a read ends at once with the
// end of the input and does not read the source (docs/FORK.md): an untimed
// read waited on the source, and a timed one left a read of it running.
func TestTimeoutWrapperReadsAfterAnIdleAbandonEndAtOnce(t *testing.T) {
	for _, timed := range []bool{false, true} {
		t.Run(map[bool]string{false: "untimed", true: "timed"}[timed], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				source := &countingSource{gate: make(chan struct{})}
				defer close(source.gate)
				wrapper := &TimeoutWrapperReader{Reader: source}
				wrapper.Abandon()
				ended := make(chan error, 1)
				go func() {
					var err error
					if timed {
						_, err = wrapper.ReadMultiBufferTimeout(time.Hour)
					} else {
						_, err = wrapper.ReadMultiBuffer()
					}
					ended <- err
				}()
				synctest.Wait()
				select {
				case err := <-ended:
					if !errors.Is(err, io.ErrClosedPipe) || source.reads.Load() != 0 {
						t.Fatalf("a read after an idle Abandon: %v after %d source reads, want the end without a read", err, source.reads.Load())
					}
				default:
					t.Fatal("a read after an idle Abandon waits on the source")
				}
			})
		})
	}
}

// closableReader has an error for its Close, and counts the calls.
type closableReader struct {
	Reader
	closed int
	err    error
}

func (r *closableReader) Close() error {
	r.closed++
	return r.err
}

// Close goes through the readers that wrap another one, with its error.
func TestReaderWrappersCloseTheWrappedReader(t *testing.T) {
	want := io.ErrClosedPipe
	for name, wrap := range map[string]func(Reader) Reader{
		"timeout":  func(r Reader) Reader { return &TimeoutWrapperReader{Reader: r} },
		"endpoint": func(r Reader) Reader { return &EndpointOverrideReader{Reader: r} },
	} {
		inner := &closableReader{err: want}
		if err := common.Close(wrap(inner)); err != want || inner.closed != 1 {
			t.Errorf("%s: Close = %v after %d closes of the wrapped reader, want %v after 1", name, err, inner.closed, want)
		}
	}
}
