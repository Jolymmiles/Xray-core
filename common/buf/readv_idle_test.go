//go:build !openbsd

package buf

import (
	"errors"
	"fmt"
	"io"
	"testing"
)

// waitingReader is a socket whose data comes at the second read. It keeps the
// buffers it was given.
type waitingReader struct {
	given []*Buffer
	reads int
	n     int32
	err   error
}

func (r *waitingReader) Init(bs []*Buffer) { r.given = append(r.given, bs...) }
func (r *waitingReader) Clear()            {}

func (r *waitingReader) Read(uintptr) (int32, error) {
	r.reads++
	if r.reads < 2 {
		return -1, nil
	}
	return r.n, r.err
}

// waitingRawConn waits for readability as syscall.RawConn does, or fails there.
type waitingRawConn struct {
	benchmarkRawConn
	wait func() error
}

func (c waitingRawConn) Read(f func(uintptr) bool) error {
	for !f(0) {
		if err := c.wait(); err != nil {
			return err
		}
	}
	return nil
}

// A connection can stay silent for hours: its reader holds no buffers then,
// whatever it has read before.
func TestReadVReaderWaitsWithoutBuffers(t *testing.T) {
	errDeadline := errors.New("deadline")
	for _, current := range []uint32{1, 2, 8} {
		for _, tc := range []struct {
			name    string
			waitErr error
			n       int32
			readErr error
			want    error
		}{
			{"data", nil, 5, nil, nil},
			{"end", nil, 0, nil, io.EOF},
			{"read error", nil, 0, io.ErrClosedPipe, io.ErrClosedPipe},
			{"wait error", errDeadline, 0, nil, errDeadline},
		} {
			t.Run(fmt.Sprintf("%d buffers, %s", current, tc.name), func(t *testing.T) {
				socket := &waitingReader{n: tc.n, err: tc.readErr}
				waits := 0
				held := func() (n int) {
					for _, b := range socket.given {
						if b != nil && b.v != nil {
							n++
						}
					}
					return n
				}
				reader := NewReadVReader(nil, waitingRawConn{wait: func() error {
					waits++
					if n := held(); n != 0 {
						t.Errorf("%d buffers are held while the connection is silent", n)
					}
					return tc.waitErr
				}}, nil)
				reader.mr = socket
				reader.alloc.current = current
				mb, err := reader.ReadMultiBuffer()
				if !errors.Is(err, tc.want) || mb.Len() != tc.n {
					t.Fatalf("read %d bytes and %v, want %d and %v", mb.Len(), err, tc.n, tc.want)
				}
				if waits == 0 {
					t.Fatal("the read did not wait")
				}
				ReleaseMulti(mb)
				if n := held(); n != 0 {
					t.Fatalf("%d buffers are left behind", n)
				}
			})
		}
	}
}
