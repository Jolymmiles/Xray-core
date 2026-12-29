package buf

import (
	"context"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Reader extends io.Reader with MultiBuffer.
type Reader interface {
	// ReadMultiBuffer reads content from underlying reader, and put it into a MultiBuffer.
	ReadMultiBuffer() (MultiBuffer, error)
}

// ErrReadTimeout is an error that happens with IO timeout.
var ErrReadTimeout = errors.New("IO timeout")

// TimeoutReader is a reader that returns error if Read() operation takes longer than the given timeout.
type TimeoutReader interface {
	Reader
	ReadMultiBufferTimeout(time.Duration) (MultiBuffer, error)
}

type TimeoutWrapperReader struct {
	Reader
	stats.Counter
	// done is set while a read that a timeout left pending runs; only the
	// reading goroutine uses it.
	done chan struct{}

	// abandon guards the pending read's result and abandoned: Abandon may
	// run on another goroutine than the reads (docs/FORK.md).
	abandon   sync.Mutex
	mb        MultiBuffer
	err       error
	abandoned bool
	// stop is closed by Abandon, so a read waiting on the pending one ends
	// at once; made on first use under abandon.
	stop chan struct{}
}

// stopped returns the channel Abandon closes.
func (r *TimeoutWrapperReader) stopped() <-chan struct{} {
	r.abandon.Lock()
	defer r.abandon.Unlock()
	if r.stop == nil {
		r.stop = make(chan struct{})
		if r.abandoned {
			close(r.stop)
		}
	}
	return r.stop
}

// errAbandoned ends every read after Abandon: a read the owner did not wait
// for may have been released, so the bytes after it must not follow as if
// nothing was missing (docs/FORK.md).
var errAbandoned = errors.New("timeout reader abandoned").Base(io.ErrClosedPipe)

// take returns the result of the pending read once it has ended.
func (r *TimeoutWrapperReader) take() (MultiBuffer, error) {
	r.done = nil
	r.abandon.Lock()
	mb, err := r.mb, r.err
	r.mb, r.err = nil, nil
	abandoned := r.abandoned
	r.abandon.Unlock()
	if abandoned {
		return nil, errAbandoned
	}
	if r.Counter != nil {
		r.Counter.Add(int64(mb.Len()))
	}
	return mb, err
}

func (r *TimeoutWrapperReader) isAbandoned() bool {
	r.abandon.Lock()
	defer r.abandon.Unlock()
	return r.abandoned
}

func (r *TimeoutWrapperReader) ReadMultiBuffer() (MultiBuffer, error) {
	if r.isAbandoned() {
		return nil, errAbandoned
	}
	if r.done != nil {
		// The pending read's producer releases its result once abandoned.
		select {
		case <-r.done:
			return r.take()
		case <-r.stopped():
			return nil, errAbandoned
		}
	}
	mb, err := r.Reader.ReadMultiBuffer()
	if r.isAbandoned() {
		ReleaseMulti(mb)
		return nil, errAbandoned
	}
	if r.Counter != nil {
		r.Counter.Add(int64(mb.Len()))
	}
	return mb, err
}

func (r *TimeoutWrapperReader) ReadMultiBufferTimeout(duration time.Duration) (MultiBuffer, error) {
	if r.isAbandoned() {
		return nil, errAbandoned
	}
	if r.done == nil {
		done := make(chan struct{})
		r.done = done
		go func() {
			mb, err := r.Reader.ReadMultiBuffer()
			r.abandon.Lock()
			if r.abandoned {
				mb = ReleaseMulti(mb)
			}
			r.mb, r.err = mb, err
			// Closed under the lock, so Abandon sees either a read that
			// has ended or one that will see abandoned.
			close(done)
			r.abandon.Unlock()
		}()
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-r.done:
		return r.take()
	case <-r.stopped():
		return nil, errAbandoned
	case <-timer.C:
		return nil, ErrReadTimeout
	}
}

// Abandon tells the reader that its owner reads no more. It does not wait,
// and it may run while another goroutine reads: a read that a timeout left
// pending releases what it returns when it ends, the result of one that has
// ended and was not taken is released now, and every read from then on,
// also one already waiting, ends with an error instead of skipping a batch.
func (r *TimeoutWrapperReader) Abandon() {
	r.abandon.Lock()
	defer r.abandon.Unlock()
	if !r.abandoned && r.stop != nil {
		close(r.stop)
	}
	r.abandoned = true
	r.mb = ReleaseMulti(r.mb)
}

// Interrupt abandons the reader and interrupts the wrapped one, for an owner
// that ends the link with common.Interrupt and knows nothing of the wrapper,
// such as the outbound handler or the sniff cache. A read that waits for the
// wrapped reader ends only when that one does.
func (r *TimeoutWrapperReader) Interrupt() {
	r.Abandon()
	common.Interrupt(r.Reader)
}

// Close implements io.Closer.
func (r *TimeoutWrapperReader) Close() error {
	r.Abandon()
	return common.Close(r.Reader)
}

// Writer extends io.Writer with MultiBuffer.
type Writer interface {
	// WriteMultiBuffer writes a MultiBuffer into underlying writer.
	WriteMultiBuffer(MultiBuffer) error
}

type (
	pooledSingleReader struct{ SingleReader }
	pooledPacketReader struct{ PacketReader }
)

var (
	pooledSingleReaders sync.Pool
	pooledPacketReaders sync.Pool
)

func newPooledSingleReader(reader io.Reader) Reader {
	pooled, _ := pooledSingleReaders.Get().(*pooledSingleReader)
	if pooled == nil {
		pooled = new(pooledSingleReader)
	}
	pooled.Reader = reader
	return pooled
}

func newPooledPacketReader(reader io.Reader) Reader {
	pooled, _ := pooledPacketReaders.Get().(*pooledPacketReader)
	if pooled == nil {
		pooled = new(pooledPacketReader)
	}
	pooled.Reader = reader
	return pooled
}

// WriteAllBytes ensures all bytes are written into the given writer.
func WriteAllBytes(writer io.Writer, payload []byte, c stats.Counter) error {
	wc := 0
	defer func() {
		if c != nil {
			c.Add(int64(wc))
		}
	}()

	for len(payload) > 0 {
		n, err := writer.Write(payload)
		wc += n
		if err != nil {
			return err
		}
		payload = payload[n:]
	}
	return nil
}

func isPacketReader(reader io.Reader) bool {
	_, ok := reader.(net.PacketConn)
	return ok
}

// NewReader creates a new Reader.
// The Reader instance doesn't take the ownership of reader.
func NewReader(reader io.Reader) Reader {
	if mr, ok := reader.(Reader); ok {
		return mr
	}
	if statConn, ok := reader.(*stat.CounterConnection); ok {
		if isPacketReader(statConn.Connection) {
			return &PacketReader{Reader: reader}
		}
		if runtime.GOOS == "linux" && useReadV() {
			if sc, ok := statConn.Connection.(syscall.Conn); ok {
				rawConn, err := sc.SyscallConn()
				if err != nil {
					errors.LogInfoInner(context.Background(), err, "failed to get sysconn")
				} else {
					return NewReadVReader(statConn.Connection, rawConn, statConn.ReadCounter)
				}
			}
		}
		return &SingleReader{Reader: reader}
	}

	if isPacketReader(reader) {
		return &PacketReader{
			Reader: reader,
		}
	}

	_, isFile := reader.(*os.File)
	if !isFile && useReadV() {
		if sc, ok := reader.(syscall.Conn); ok {
			rawConn, err := sc.SyscallConn()
			if err != nil {
				errors.LogInfoInner(context.Background(), err, "failed to get sysconn")
			} else {
				return NewReadVReader(reader, rawConn, nil)
			}
		}
	}

	return &SingleReader{
		Reader: reader,
	}
}

// NewPooledReader is an opt-in variant of NewReader for connection-scoped
// users whose owner calls ReleasePooledReader when the reader is unreachable.
func NewPooledReader(reader io.Reader) Reader {
	if mr, ok := reader.(Reader); ok {
		return mr
	}
	if statConn, ok := reader.(*stat.CounterConnection); ok {
		if isPacketReader(statConn.Connection) {
			return newPooledPacketReader(reader)
		}
		if runtime.GOOS == "linux" && useReadV() {
			if sc, ok := statConn.Connection.(syscall.Conn); ok {
				rawConn, err := sc.SyscallConn()
				if err != nil {
					errors.LogInfoInner(context.Background(), err, "failed to get sysconn")
				} else {
					return NewPooledReadVReader(statConn.Connection, rawConn, statConn.ReadCounter)
				}
			}
		}
		return newPooledSingleReader(reader)
	}
	if isPacketReader(reader) {
		return newPooledPacketReader(reader)
	}
	_, isFile := reader.(*os.File)
	if !isFile && useReadV() {
		if sc, ok := reader.(syscall.Conn); ok {
			rawConn, err := sc.SyscallConn()
			if err != nil {
				errors.LogInfoInner(context.Background(), err, "failed to get sysconn")
			} else {
				return NewPooledReadVReader(reader, rawConn, nil)
			}
		}
	}
	return newPooledSingleReader(reader)
}

// ReleasePooledReader clears retained connection state and returns readers
// created by NewPooledReader to their pools. Other Reader values are ignored.
func ReleasePooledReader(reader Reader) {
	switch reader := reader.(type) {
	case *pooledSingleReader:
		reader.Reader = nil
		pooledSingleReaders.Put(reader)
	case *pooledPacketReader:
		reader.Reader = nil
		pooledPacketReaders.Put(reader)
	default:
		if reader, ok := reader.(interface{ releasePooledReader() }); ok {
			reader.releasePooledReader()
		}
	}
}

// NewPacketReader creates a new PacketReader based on the given reader.
func NewPacketReader(reader io.Reader) Reader {
	if mr, ok := reader.(Reader); ok {
		return mr
	}

	return &PacketReader{
		Reader: reader,
	}
}

func isPacketWriter(writer io.Writer) bool {
	if _, ok := writer.(net.PacketConn); ok {
		return true
	}

	// If the writer doesn't implement syscall.Conn, it is probably not a TCP connection.
	if _, ok := writer.(syscall.Conn); !ok {
		return true
	}
	return false
}

// NewWriter creates a new Writer.
func NewWriter(writer io.Writer) Writer {
	if mw, ok := writer.(Writer); ok {
		return mw
	}

	if statConn, ok := writer.(*stat.CounterConnection); ok {
		if isPacketWriter(statConn.Connection) {
			return &SequentialWriter{Writer: writer}
		}
		return &BufferToBytesWriter{
			Writer:  statConn.Connection,
			counter: statConn.WriteCounter,
		}
	}

	if isPacketWriter(writer) {
		return &SequentialWriter{
			Writer: writer,
		}
	}
	return &BufferToBytesWriter{
		Writer: writer,
	}
}
