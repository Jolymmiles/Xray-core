//go:build !openbsd

package buf

import (
	"errors"
	"os"
	"testing"
)

// badSocket is fd -1 on POSIX and INVALID_HANDLE_VALUE on Windows.
const badSocket = ^uintptr(0)

var errKeptWaiting = errors.New("the reader kept waiting for readiness on a bad socket")

// badSocketRawConn calls the read function as syscall.RawConn does, again
// after each readiness wait it requests, up to a bound.
type badSocketRawConn struct{}

func (badSocketRawConn) Read(f func(uintptr) bool) error {
	// The Windows reader asks for one wait before its first WSARecv.
	for range 3 {
		if f(badSocket) {
			return nil
		}
	}
	return errKeptWaiting
}

func (badSocketRawConn) Control(func(uintptr)) error    { panic("unused") }
func (badSocketRawConn) Write(func(uintptr) bool) error { panic("unused") }

// A failed readv or WSARecv ends the read with its error (upstream
// 88227214); only "not ready" asks for another readiness wait.
func TestReadVReaderReturnsTheReadError(t *testing.T) {
	reader := NewReadVReader(nil, badSocketRawConn{}, nil)
	// A reader reads one buffer at a time until a read fills one; two take readv.
	reader.alloc.current = 2
	mb, err := reader.ReadMultiBuffer()
	ReleaseMulti(mb)
	if err == nil {
		t.Fatal("a read on a bad socket succeeded")
	}
	if errors.Is(err, errKeptWaiting) {
		t.Fatal(err)
	}
	// The socket error itself, not an end of stream that hides it.
	var syscallErr *os.SyscallError
	if !errors.As(err, &syscallErr) {
		t.Fatalf("the read ended with %v (%T), want the system call's error", err, err)
	}
}
