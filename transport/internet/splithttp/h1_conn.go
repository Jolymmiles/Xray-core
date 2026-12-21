package splithttp

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/xtls/xray-core/common/errors"
)

// H1Conn is a pooled HTTP/1.1 upload socket. Posts are pipelined, as
// upstream's: a post returns once its request is written, and the socket's
// reader takes the responses as they come, so no post waits for an earlier
// one's answer. Only the post holding the socket, taken from the pool,
// touches written.
type H1Conn struct {
	net.Conn
	written   int64
	responses *h1Responses
}

// h1Responses is what the reader of one socket leaves its posts; they read
// it after done closes. The reader holds neither the H1Conn nor anything
// that holds it, so a socket the pool drops still becomes unreachable and
// closes.
type h1Responses struct {
	done     chan struct{}
	answered int64 // 200 responses read in full
	readErr  error // what ended the reader when no response failed
	refusal  error // a response other than 200
	broken   error // a 200 response whose body failed
}

func NewH1Conn(conn net.Conn) *H1Conn {
	responses := &h1Responses{done: make(chan struct{})}
	go responses.read(conn)
	return &H1Conn{Conn: conn, responses: responses}
}

// read takes the responses of conn until one is refused or broken, or the
// socket ends, then closes conn.
func (r *h1Responses) read(conn net.Conn) {
	defer close(r.done)
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			r.readErr = err
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			r.refusal = fmt.Errorf("got non-200 error response code: %d", resp.StatusCode)
			return
		}
		_, readErr := io.Copy(io.Discard, resp.Body)
		if err := errors.Combine(readErr, resp.Body.Close()); err != nil {
			r.broken = fmt.Errorf("reading upload response body: %w", err)
			return
		}
		r.answered++
		if resp.Close {
			r.readErr = io.EOF
			return
		}
	}
}

// ended reports whether the socket's reader has stopped.
func (c *H1Conn) ended() bool {
	select {
	case <-c.responses.done:
		return true
	default:
		return false
	}
}

// stop closes the socket and waits for its reader, which the close ends.
func (c *H1Conn) stop() {
	_ = c.Close()
	<-c.responses.done
}

// h1UploadFailure ends an upload. broken marks a failed socket rather than
// an answer of the server.
type h1UploadFailure struct {
	err    error
	broken bool
}

func (f *h1UploadFailure) Error() string { return f.err.Error() }
func (f *h1UploadFailure) Unwrap() error { return f.err }

// endedError, once the reader has stopped, reports what ends the upload: a
// refusal, a broken response, or requests the socket ended without
// answering. It is nil for a socket that ended with every request answered,
// which a post leaves for another.
func (c *H1Conn) endedError() *h1UploadFailure {
	r := c.responses
	switch {
	case r.refusal != nil:
		return &h1UploadFailure{err: r.refusal}
	case r.broken != nil:
		return &h1UploadFailure{err: r.broken, broken: true}
	case c.written > r.answered:
		return &h1UploadFailure{err: fmt.Errorf("reading upload response, %d outstanding: %w", c.written-r.answered, r.readErr), broken: true}
	}
	return nil
}
