package dispatcher

import (
	"errors"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// terminalSource returns its payload with err once, and EOF from a read
// after that, as a TCP connection does after a reset or its end.
type terminalSource struct {
	read    bool
	payload string
	err     error
}

func (s *terminalSource) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if s.read {
		return nil, io.EOF
	}
	s.read = true
	return buf.MultiBuffer{buf.FromBytes([]byte(s.payload))}, s.err
}

// collectSink keeps what it is given.
type collectSink struct{ payload string }

func (s *collectSink) WriteMultiBuffer(m buf.MultiBuffer) error {
	s.payload += m.String()
	buf.ReleaseMulti(m)
	return nil
}

// The error that ended the input during sniffing reaches the outbound after
// the cached bytes (docs/FORK.md): the copy read the input again, and a
// reset became the clean end that a connection reports after it. Sniffers
// still judge only what came before the error.
func TestSniffCacheKeepsTheErrorThatEndedTheInput(t *testing.T) {
	for _, tc := range []string{"first", "copy", "reset", "empty"} {
		t.Run(tc, func(t *testing.T) {
			s := &terminalSource{payload: "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n", err: io.EOF}
			if tc == "empty" {
				s.payload = ""
			}
			if tc == "reset" {
				s.err = errors.New("reset before end")
			}
			w := &buf.TimeoutWrapperReader{Reader: s}
			defer w.Abandon()
			r := newCachedReader(w)
			defer r.Interrupt()
			_, _ = r.Cache(time.Second)
			out := new(collectSink)
			if tc == "first" || tc == "empty" {
				// The cached bytes come first, the end on the next read.
				err := buf.CopyFirstTimeout(r, out, time.Second)
				if err == nil {
					err = buf.Copy(r, out)
				}
				if err != nil || out.payload != s.payload {
					t.Errorf("payload=%q err=%v", out.payload, err)
				}
			} else {
				err := buf.Copy(r, out)
				if (tc == "copy" && err != nil) || (tc == "reset" && !errors.Is(err, s.err)) || out.payload != s.payload {
					t.Errorf("payload=%q err=%v", out.payload, err)
				}
			}
		})
	}
}

// emptyBatchReader returns one empty buffer with err.
type emptyBatchReader struct {
	b   *buf.Buffer
	err error
}

func (r emptyBatchReader) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }
func (r emptyBatchReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return buf.MultiBuffer{r.b}, r.err
}

// A batch of empty buffers that sniffing reads goes back to the pool, with
// an error or without one (docs/FORK.md).
func TestSniffCacheReleasesAnEmptyBatch(t *testing.T) {
	for _, which := range []string{"eof", "nil"} {
		t.Run(which, func(t *testing.T) {
			b := buf.New()
			defer b.Release()
			var e error
			if which == "eof" {
				e = io.EOF
			}
			r := newCachedReader(emptyBatchReader{b, e})
			p, err := r.Cache(time.Second)
			r.Interrupt()
			if err != e || len(p) != 0 || b.Cap() != 0 {
				t.Fatalf("len=%d err=%v input capacity after Interrupt=%d", len(p), err, b.Cap())
			}
		})
	}
}
