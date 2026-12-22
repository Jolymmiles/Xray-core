package xmc

import (
	"context"
	"errors"
	"io"
	"sync"
)

// readAheadLimit is how many bytes a client may send before the login answers
// it. A client that follows the protocol sends none.
const readAheadLimit = 16 << 10

var (
	errClientGone  = errors.New("the client closed the connection")
	errClientFlood = errors.New("the client sent too much before the login answered it")
)

// readAhead reads the client's bytes while the login waits for the session
// server, because only a read shows that the client is gone. The login's next
// reads return what came in meanwhile first.
type readAhead struct {
	source io.Reader

	access  sync.Mutex
	changed sync.Cond // of the fields below
	reading bool      // watch still reads the source
	rest    []byte
}

func newReadAhead(source io.Reader) *readAhead {
	r := &readAhead{source: source}
	r.changed.L = &r.access
	return r
}

// watch returns a context that ends with ctx or when the client's connection
// ends or brings too much, and stop, which returns the reason if it was the
// client. After stop a read that is already waiting still takes the client's
// next bytes, and Read waits for it.
func (r *readAhead) watch(ctx context.Context) (watched context.Context, stop func() error) {
	watched, cancel := context.WithCancelCause(ctx)
	r.reading = true
	go func() {
		chunk := make([]byte, 512)
		for reading := true; reading; {
			n, err := r.source.Read(chunk)
			r.access.Lock()
			r.rest = append(r.rest, chunk[:n]...)
			switch {
			case len(r.rest) > readAheadLimit:
				cancel(errClientFlood)
			case err != nil && !isTimeoutError(err):
				cancel(errClientGone)
			}
			// The login's own read meets an error again. A timeout is the
			// login window's, and says nothing about the client.
			reading = err == nil && watched.Err() == nil
			r.reading = reading
			r.changed.Signal()
			r.access.Unlock()
		}
	}()
	return watched, func() error {
		cancel(nil)
		if cause := context.Cause(watched); cause == errClientGone || cause == errClientFlood {
			return cause
		}
		return nil
	}
}

func (r *readAhead) Read(p []byte) (int, error) {
	r.access.Lock()
	for r.reading && len(r.rest) == 0 {
		r.changed.Wait()
	}
	if len(r.rest) == 0 {
		r.access.Unlock()
		return r.source.Read(p)
	}
	defer r.access.Unlock()
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}
