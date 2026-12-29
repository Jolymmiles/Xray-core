//go:build !openbsd

package buf

import (
	"io"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/platform"
)

type allocStrategy struct {
	current uint32
}

func (s *allocStrategy) Current() uint32 {
	return s.current
}

func (s *allocStrategy) Adjust(n uint32) {
	if n >= s.current {
		s.current *= 2
	} else {
		s.current = n
	}

	if s.current > 8 {
		s.current = 8
	}

	if s.current == 0 {
		s.current = 1
	}
}

// ponytail: the returned slice is handed to the consumer along with the
// buffers, so it must be freshly allocated. Reusing storage owned by the reader
// lets the consumer's ReleaseMulti/MergeMulti write into it (see 9f132ce3).
func (s *allocStrategy) Alloc() []*Buffer {
	bs := make([]*Buffer, s.current)
	for i := range bs {
		bs[i] = New()
	}
	return bs
}

type multiReader interface {
	Init([]*Buffer)
	// Read returns (-1, nil) only when RawConn should wait for readability.
	Read(fd uintptr) (int32, error)
	Clear()
}

// ReadVReader is a Reader that uses readv(2) syscall to read data.
type ReadVReader struct {
	io.Reader
	rawConn syscall.RawConn
	mr      multiReader
	alloc   allocStrategy
	counter stats.Counter
	// drained is set once Reader has given data. A connection behind a PROXY
	// header holds what came with it, less than one buffer; after that its
	// socket can be read past it.
	drained bool

	// of the read at work
	tryFunc func(fd uintptr) bool // try, made once
	waited  bool
	bs      []*Buffer
	nBytes  int32
	readErr error
}

var readVReaderPool sync.Pool

// NewReadVReader creates a new ReadVReader.
func NewReadVReader(reader io.Reader, rawConn syscall.RawConn, counter stats.Counter) *ReadVReader {
	return &ReadVReader{
		Reader:  reader,
		rawConn: rawConn,
		alloc: allocStrategy{
			current: 1,
		},
		mr:      newMultiReader(),
		counter: counter,
	}
}

// NewPooledReadVReader creates a recyclable connection-scoped readv reader.
func NewPooledReadVReader(reader io.Reader, rawConn syscall.RawConn, counter stats.Counter) *ReadVReader {
	pooled, _ := readVReaderPool.Get().(*ReadVReader)
	if pooled == nil {
		pooled = &ReadVReader{mr: newMultiReader()}
	}
	pooled.Reader = reader
	pooled.rawConn = rawConn
	pooled.alloc.current = 1
	pooled.drained = false
	pooled.counter = counter
	return pooled
}

// ReleasePooledReadVReader clears retained connection state before reuse.
func ReleasePooledReadVReader(reader *ReadVReader) {
	if reader == nil {
		return
	}
	reader.mr.Clear()
	reader.Reader = nil
	reader.rawConn = nil
	reader.alloc.current = 1
	reader.counter = nil
	readVReaderPool.Put(reader)
}

func (r *ReadVReader) releasePooledReader() {
	ReleasePooledReadVReader(r)
}

// try is what rawConn.Read calls until it returns true. The buffers are taken
// for each try: a connection that is silent holds none.
func (r *ReadVReader) try(fd uintptr) bool {
	if !r.waited {
		r.waited = true
		return false
	}
	r.bs = r.alloc.Alloc()
	r.mr.Init(r.bs)
	r.nBytes, r.readErr = r.mr.Read(fd)
	r.mr.Clear()
	if r.nBytes < 0 {
		ReleaseMulti(MultiBuffer(r.bs))
		r.bs = nil
		return false
	}
	return true
}

func (r *ReadVReader) readMulti() (MultiBuffer, error) {
	if r.tryFunc == nil {
		r.tryFunc = r.try
	}
	r.waited, r.nBytes = !readvWaitsFirst, 0
	err := r.rawConn.Read(r.tryFunc)
	bs, nBytes := r.bs, r.nBytes
	if err == nil {
		err = r.readErr
	}
	r.bs, r.readErr = nil, nil
	if err != nil {
		ReleaseMulti(MultiBuffer(bs))
		return nil, err
	}

	if nBytes == 0 {
		ReleaseMulti(MultiBuffer(bs))
		return nil, io.EOF
	}

	nBuf := 0
	for nBuf < len(bs) {
		if nBytes <= 0 {
			break
		}
		end := nBytes
		if end > Size {
			end = Size
		}
		bs[nBuf].end = end
		nBytes -= end
		nBuf++
	}

	for i := nBuf; i < len(bs); i++ {
		bs[i].Release()
		bs[i] = nil
	}

	return MultiBuffer(bs[:nBuf]), nil
}

// ReadMultiBuffer implements Reader.
func (r *ReadVReader) ReadMultiBuffer() (MultiBuffer, error) {
	if r.alloc.Current() == 1 && (!r.drained || readvWaitsFirst) {
		b, err := ReadBuffer(r.Reader)
		if b.IsFull() {
			r.alloc.Adjust(1)
		}
		if b != nil {
			r.drained = true
			if r.counter != nil {
				r.counter.Add(int64(b.Len()))
			}
		}
		return MultiBuffer{b}, err
	}
	mb, err := r.readMulti()
	if r.counter != nil && mb != nil {
		r.counter.Add(int64(mb.Len()))
	}
	if err != nil {
		return nil, err
	}
	// One buffer is enough until a read fills it.
	if r.alloc.Current() > 1 || mb[0].IsFull() {
		r.alloc.Adjust(uint32(len(mb)))
	}
	return mb, nil
}

var useReadv atomic.Bool

func useReadV() bool {
	return useReadv.Load()
}

func reloadEnvSettings() error {
	const defaultFlagValue = "NOT_DEFINED_AT_ALL"
	value := platform.NewEnvFlag(platform.UseReadV).GetValue(func() string { return defaultFlagValue })
	enabled := false
	switch value {
	case defaultFlagValue, "auto", "enable":
		enabled = true
	}
	useReadv.Store(enabled)
	return nil
}

func init() {
	platform.RegisterEnvReload(reloadEnvSettings)
}
