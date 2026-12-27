//go:build !openbsd

package buf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"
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
		if current == 1 && readvWaitsFirst {
			continue // a single buffer is read through the connection there
		}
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
				reader.drained = true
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

// The first read goes through the connection, and on Windows every read of one
// buffer. The others go to the socket, small ones too.
func TestReadVReaderReadsTheConnectionFirst(t *testing.T) {
	errSocket := errors.New("the socket was asked")
	raw := waitingRawConn{wait: func() error { return errSocket }}
	for range 2 { // the second reader comes from the pool, if it keeps it
		reader := NewPooledReadVReader(strings.NewReader("ab"), raw, nil)
		reader.Reader = iotest.OneByteReader(reader.Reader)
		mb, err := reader.ReadMultiBuffer()
		if err != nil || mb.String() != "a" {
			t.Fatalf("the first read returned %q and %v", mb.String(), err)
		}
		ReleaseMulti(mb)
		reader.mr = new(waitingReader)
		mb, err = reader.ReadMultiBuffer()
		if readvWaitsFirst {
			if err != nil || mb.String() != "b" {
				t.Fatalf("the second read returned %q and %v", mb.String(), err)
			}
		} else if !errors.Is(err, errSocket) {
			t.Fatalf("the second read returned %q and %v, want the socket's error", mb.String(), err)
		}
		ReleaseMulti(mb)
		ReleasePooledReadVReader(reader)
	}
	used := &ReadVReader{mr: newMultiReader(), drained: true}
	readVReaderPool.Put(used)
	for range 100 { // until the pool hands it out
		reader := NewPooledReadVReader(nil, raw, nil)
		if reader.drained {
			t.Fatal("a pooled reader skips the first read through its new connection")
		}
		if reader == used {
			break
		}
	}
}

// Data that is there is read at once, except where a try would block the thread.
func TestReadVReaderWaitsFirstWhereItMust(t *testing.T) {
	socket := &waitingReader{reads: 1, n: 5}
	waits := 0
	reader := NewReadVReader(nil, waitingRawConn{wait: func() error {
		waits++
		if socket.reads != 1 {
			t.Error("tried before it waited")
		}
		return nil
	}}, nil)
	reader.mr = socket
	reader.alloc.current = 2
	mb, err := reader.ReadMultiBuffer()
	if err != nil || mb.Len() != 5 {
		t.Fatalf("read %d bytes and %v", mb.Len(), err)
	}
	ReleaseMulti(mb)
	if (waits != 0) != readvWaitsFirst {
		t.Fatalf("waited %d times", waits)
	}
}

// What was handed out is the consumer's: later reads and the next connection
// that takes the pooled reader do not write to it.
func TestReadVReaderLeavesWhatItReturned(t *testing.T) {
	var kept []MultiBuffer
	var want [][]byte
	for range 3 {
		tcpReader, client := tcpPair(t)
		for _, conn := range []net.Conn{client, tcpReader.Reader.(net.Conn)} {
			if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		reader := NewPooledReader(tcpReader.Reader)
		for i := range 6 {
			message := bytes.Repeat([]byte{byte(len(kept) + 1)}, 3*Size)
			if i == 0 {
				message = message[:Size] // read through the connection
			}
			if _, err := client.Write(message); err != nil {
				t.Fatal(err)
			}
			for left := len(message); left > 0; {
				mb, err := reader.ReadMultiBuffer()
				if err != nil {
					t.Fatal(err)
				}
				left -= int(mb.Len())
				kept, want = append(kept, mb), append(want, message[:mb.Len()])
			}
		}
		ReleasePooledReader(reader)
	}
	for i, mb := range kept {
		got := make([]byte, mb.Len())
		mb.Copy(got)
		if !bytes.Equal(got, want[i]) {
			t.Errorf("read %d was written to later", i)
		}
		ReleaseMulti(mb)
	}
}
