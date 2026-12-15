package buf_test

import (
	"crypto/tls"
	"io"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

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
	synctest.Test(t, func(t *testing.T) {
		results := make(chan MultiBuffer)
		reader := &TimeoutWrapperReader{Reader: &controlledReader{result: results}}
		if got, _ := reader.ReadMultiBufferTimeout(time.Millisecond); !got.IsEmpty() {
			t.Fatalf("timed-out read returned %q, want no payload", got.String())
		}

		reader.Abandon()
		b := New()
		b.WriteString("late")
		results <- MultiBuffer{b}
		synctest.Wait()
		if b.Len() != 0 {
			t.Fatal("the read that ended after Abandon kept its buffer")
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
