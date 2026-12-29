// Package stall ends what a web server does for a visitor who has stopped: who
// sends nothing more of an upload, or takes nothing more of an answer. The
// masquerades of MASQUE and Hysteria use it.
package stall

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

const (
	Timeout = 60 * time.Second // between two reads of a body or writes of an answer, as nginx and Caddy
	Step    = 5 * time.Second  // how often it is noticed that a write goes on
)

// Write writes p as long as some of it is taken in every Timeout,
// and until end if there is one. How much was taken shows only when a write
// returns, so each has Step.
func Write(p []byte, end func() time.Time, setDeadline func(time.Time), write func([]byte) (int, error)) (written int, err error) {
	for taken := time.Now(); ; {
		setDeadline(time.Now().Add(Step))
		n, err := write(p[written:])
		written += n
		if n > 0 {
			taken = time.Now()
		}
		if written == len(p) || !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(taken) >= Timeout {
			return written, err
		}
		if end := end(); !end.IsZero() && !time.Now().Before(end) {
			return written, err
		}
	}
}

// Body is the body of a request. It ends the connection of a visitor who stops in the middle of an
// upload. After the body there is no deadline, not even if it is read past its
// end: net/http keeps reading to learn that the visitor has left, and the
// answer may take long.
type Body struct {
	io.ReadCloser
	conn    *http.ResponseController
	stalled *atomic.Bool // set when the visitor has stopped, if not nil

	mu    sync.Mutex
	ended bool // no more is wanted of the body
}

func (b *Body) setDeadline(t time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ended {
		b.conn.SetReadDeadline(t)
	}
}

// Extend gives the next read its time.
func (b *Body) Extend() { b.setDeadline(time.Now().Add(Timeout)) }

// NewBody returns body with the limit; conn is where the request came from.
func NewBody(body io.ReadCloser, conn *http.ResponseController) *Body {
	return &Body{ReadCloser: body, conn: conn}
}

// abort ends the Read at work and all that follow. Whoever sends the body to the
// site over HTTP/2 waits for it even when the request is cancelled.
func (b *Body) abort() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ended = true
	b.conn.SetReadDeadline(time.Now())
}

func (b *Body) Read(p []byte) (int, error) {
	b.Extend()
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.setDeadline(time.Time{})
	}
	if b.stalled != nil && errors.Is(err, os.ErrDeadlineExceeded) {
		b.stalled.Store(true)
	}
	return n, err
}

// LimitHTTP3 resets the stream of a visitor who stops in the middle of an upload,
// or takes nothing of the answer for Timeout. HTTP/2 has this in its server,
// HTTP/1.1 below it.
func LimitHTTP3(site http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 {
			site.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		answer := &http3Answer{ResponseWriter: w, stream: http.NewResponseController(w), cancel: cancel}
		defer answer.finish()
		r = r.WithContext(context.WithValue(ctx, answerKey{}, answer))
		if r.Body != nil && r.Body != http.NoBody && r.Method != http.MethodConnect {
			answer.body = &Body{ReadCloser: r.Body, conn: answer.stream, stalled: &answer.stalled}
			r.Body = answer.body
		}
		site.ServeHTTP(answer, r)
		answer.served = true
	})
}

type answerKey struct{}

// LengthUnknown is told, with the context of a visitor's request, that the site
// has not said how long its answer is. Without it the length of an answer that
// ends before its header is sent is what was written, which is 0 for HEAD.
func LengthUnknown(ctx context.Context) {
	if answer, ok := ctx.Value(answerKey{}).(*http3Answer); ok {
		answer.lengthUnknown = true
	}
}

// http3Answer is the answer to a visitor over HTTP/3.
type http3Answer struct {
	http.ResponseWriter
	stream  *http.ResponseController
	cancel  context.CancelFunc // of the request to the site
	body    *Body              // what the visitor uploads, or nil
	stalled atomic.Bool
	started bool
	served  bool // the handler has returned and not panicked

	lengthUnknown bool
}

// stall notes that the visitor has stopped. The proxy ignores a flush that fails,
// and may be waiting for a site that says nothing more.
func (w *http3Answer) stall() {
	w.stalled.Store(true)
	w.cancel()
	if w.body != nil {
		w.body.abort()
	}
}

func (w *http3Answer) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// WriteHeader leaves out what the proxy says about an upload that has stopped,
// and preliminary answers, which a "string" can have as its status: they would
// be written at once, and what is left of one breaks the answer. A status under
// 100 is for the server to refuse.
func (w *http3Answer) WriteHeader(status int) {
	if w.stalled.Load() || status >= http.StatusContinue && status < http.StatusOK {
		return
	}
	w.started = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *http3Answer) Write(p []byte) (written int, err error) {
	if w.stalled.Load() {
		return 0, os.ErrDeadlineExceeded
	}
	w.started = true
	written, err = Write(p, func() time.Time { return time.Time{} }, func(t time.Time) { w.stream.SetWriteDeadline(t) }, w.ResponseWriter.Write)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		w.stall()
	}
	return written, err
}

func (w *http3Answer) FlushError() error { return w.flush(w.stream.Flush) }

func (w *http3Answer) flush(flush func() error) error {
	if w.stalled.Load() {
		return os.ErrDeadlineExceeded
	}
	w.started = true
	w.stream.SetWriteDeadline(time.Now().Add(Timeout))
	err := flush()
	if errors.Is(err, os.ErrDeadlineExceeded) {
		w.stall()
	}
	return err
}

func (w *http3Answer) Flush() { w.FlushError() }

// finish is deferred by the handler.
func (w *http3Answer) finish() {
	if w.served && w.started {
		// The server would do it, and report a stall in its own way.
		if answer, ok := w.ResponseWriter.(interface{ Finish() error }); ok && !w.lengthUnknown {
			w.flush(answer.Finish) // adds the length of a short answer
		} else {
			w.FlushError()
		}
	}
	w.stream.SetWriteDeadline(time.Now().Add(Timeout)) // for the trailers
	if !w.stalled.Load() {
		return
	}
	if p := recover(); p != nil && p != http.ErrAbortHandler {
		panic(p)
	}
	if answer, ok := w.ResponseWriter.(interface{ Reset(http3.ErrCode) bool }); ok && answer.Reset(http3.ErrCodeGeneralProtocolError) {
		return // as nginx
	}
	if streamer, ok := w.ResponseWriter.(http3.HTTPStreamer); ok && !w.started {
		if stream, err := streamer.HTTPStream(); err == nil {
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeGeneralProtocolError)) // as nginx
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeGeneralProtocolError))
			return
		}
	}
	panic(http.ErrAbortHandler)
}
