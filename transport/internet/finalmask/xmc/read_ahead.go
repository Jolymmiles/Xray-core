package xmc

import (
	"context"
	"errors"
	"io"
)

var errClientGone = errors.New("the client closed the connection")

// readAhead reads the client's bytes while the login waits for the session
// server, because only a read shows that the client is gone. The login's next
// reads return what came in meanwhile first.
type readAhead struct {
	source io.Reader
	chunks chan []byte // nil unless watch reads the source
	rest   []byte
}

// watch returns a context that ends with ctx, with stop, or with the cause
// errClientGone when the client's connection does. After stop a read that is
// already waiting still takes the client's next bytes, and Read waits for it.
// A client that keeps sending is read up to the capacity of chunks.
func (r *readAhead) watch(ctx context.Context) (watched context.Context, stop func()) {
	watched, cancel := context.WithCancelCause(ctx)
	chunks := make(chan []byte, 8)
	r.chunks = chunks
	go func() {
		defer close(chunks)
		for range cap(chunks) {
			chunk := make([]byte, 512)
			n, err := r.source.Read(chunk)
			chunks <- chunk[:n]
			if err != nil {
				// The login's own read meets the error again. A timeout is the
				// login window's, and says nothing about the client.
				if !isTimeoutError(err) {
					cancel(errClientGone)
				}
				return
			}
			if watched.Err() != nil {
				return
			}
		}
	}()
	return watched, func() { cancel(nil) }
}

func (r *readAhead) Read(p []byte) (int, error) {
	for len(r.rest) == 0 && r.chunks != nil {
		chunk, ok := <-r.chunks
		if !ok {
			r.chunks = nil
		}
		r.rest = chunk
	}
	if len(r.rest) == 0 {
		return r.source.Read(p)
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}
