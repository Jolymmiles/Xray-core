package hysteria

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"errors"
	"io"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/quic-go/qpack"
	xerrors "github.com/xtls/xray-core/common/errors"
	"golang.org/x/net/http/httpguts"
)

const (
	frameTypeData    = 0
	frameTypeHeaders = 1

	// A longer header is not looked at before http3 does.
	maxPeekedHeader = 8 << 10
	// As much of a page waits for its end, which gives it a length, as in http3.
	maxHeldPage = 4096
)

// RequestStreams are the streams on which visitors have asked over HTTP/3. http3
// writes a header in random order, so an answer whose order is known is written
// here.
type RequestStreams struct {
	streams sync.Map    // the context of a *quic.Stream to the stream
	some    atomic.Bool // there was one
	caddy   atomic.Bool // the site is one
}

// Add is called for a stream before http3 gets it.
func (s *RequestStreams) Add(stream *quic.Stream) {
	ctx := stream.Context()
	s.some.Store(true)
	s.streams.Store(ctx, stream)
	context.AfterFunc(ctx, func() { s.streams.Delete(ctx) })
}

// Refuse answers the request on stream if it is one that nginx refuses and the
// site is nginx. Otherwise, and for a CONNECT, it leaves the stream to
// http3 as it was.
func (s *RequestStreams) Refuse(stream *quic.Stream, remote string, state *gotls.ConnectionState, site http.Handler) (handled bool) {
	fields := peekRequest(stream)
	if fields == nil || slices.Contains(fields, HeaderField{":method", http.MethodConnect}) {
		return false
	}
	if !RefusedByNginx(fields) && ConnectionField(fields) == "" {
		return false
	}
	answer := &http3Answer{header: make(http.Header), stream: stream, head: slices.Contains(fields, HeaderField{":method", http.MethodHead})}
	defer func() {
		if p := recover(); p != nil { // http3 does so for its own handlers, and this is none
			if p != http.ErrAbortHandler {
				xerrors.LogError(stream.Context(), "panic serving ", remote, " over HTTP/3: ", p, "\n", string(debug.Stack()))
			}
			handled = true
		}
	}()
	defer answer.finish()
	served, server := ServeRefusal(stream.Context(), answer, fields, 3, remote, state, site)
	if !served {
		stream.SetDeadline(time.Time{})
		if isNginx(server) && s.serveWithout(answer, fields, remote, state, site) {
			return true
		}
		answer.stream = nil
		return false
	}
	answer.served = true
	return true
}

// serveWithout answers a request that only fields of HTTP/1.1 keep http3 from, as nginx
// before 1.31.0 does. What an upload would be is not looked at: its answer is the 400
// page.
func (s *RequestStreams) serveWithout(answer *http3Answer, fields []HeaderField, remote string, state *gotls.ConnectionState, site http.Handler) bool {
	ctx, cancel := context.WithCancel(answer.stream.Context())
	defer cancel()
	r, err := withoutConnectionFields(ctx, fields, remote, state)
	if err != nil || !withoutBody(fields) {
		return false
	}
	answer.header["Content-Type"] = nil // as for any other request
	site.ServeHTTP(answer, r)
	answer.served = true
	return true
}

// peekRequest returns the header of the request that begins the stream, or nil if
// there is none that can be read.
func peekRequest(stream *quic.Stream) []HeaderField {
	start := make([]byte, 2)
	if n, _ := stream.Peek(start); n < len(start) || start[0] != frameTypeHeaders {
		return nil
	}
	start = make([]byte, 1+1<<(start[1]>>6))
	if n, _ := stream.Peek(start); n < len(start) {
		return nil
	}
	length, _, err := quicvarint.Parse(start[1:])
	if err != nil || length > maxPeekedHeader {
		return nil
	}
	frame := make([]byte, len(start)+int(length))
	if n, _ := stream.Peek(frame); n < len(frame) {
		return nil
	}
	fields := []HeaderField{}
	for next := qpack.NewDecoder().Decode(frame[len(start):]); ; {
		f, err := next()
		if err == io.EOF {
			return fields
		}
		if err != nil {
			return nil
		}
		fields = append(fields, HeaderField{f.Name, f.Value})
	}
}

// Order lets site answer visitors over HTTP/3 with the header in its order.
func (s *RequestStreams) Order(site http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 {
			site.ServeHTTP(w, r)
			return
		}
		ctx, order := WithAnswerOrder(r.Context())
		r = r.WithContext(ctx)
		if answer, ok := w.(*http3Answer); ok {
			answer.order = order
			site.ServeHTTP(w, r)
			return
		}
		if refusal, ok := w.(*refusalWriter); ok {
			if answer, ok := refusal.ResponseWriter.(*http3Answer); ok {
				answer.order = order
			}
			site.ServeHTTP(w, r)
			return
		}
		answer := &http3Answer{http3: w, streams: s, header: w.Header(), order: order, head: r.Method == http.MethodHead}
		defer answer.finish()
		site.ServeHTTP(answer, r)
		answer.served = true
	})
}

// http3Answer is an answer over HTTP/3. Until its header is written, and also after
// it if the order is not known, it is the one of http3.
type http3Answer struct {
	http3   http.ResponseWriter // nil if http3 does not know of the request
	streams *RequestStreams
	stream  *quic.Stream  // nil while the answer is http3's
	taken   *http3.Stream // what http3 knows stream as, if it does
	order   *AnswerOrder
	header  http.Header
	head    bool // the request was a HEAD
	served  bool // the handler has returned and not panicked
	over    bool // the stream was reset
	hungUp  bool // the site has closed its connection instead of an answer

	status   int
	length   int64 // the Content-Length, or -1
	written  int64 // of the page
	sent     bool  // the header is in frame, or behind it
	page     []byte
	trailers []string

	frame     []byte // begun and not written
	dataFrame int    // what the DATA frame at work still has to get
}

func (w *http3Answer) Header() http.Header { return w.header }

func (w *http3Answer) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	if status < http.StatusOK || status > 999 {
		if w.http3 == nil {
			panic(http.ErrAbortHandler)
		}
		w.http3.WriteHeader(status) // refuses it
		return
	}
	if caddy, known := IsCaddy(w.header); known && w.streams != nil {
		w.streams.caddy.Store(caddy)
	}
	if w.order != nil && w.order.hidesHTTP3 {
		w.header.Del("Alt-Svc")
	}
	if w.http3 != nil {
		w.takeOver()
		if w.stream == nil {
			w.status = status
			w.http3.WriteHeader(status)
			return
		}
	}
	w.status = status
	if _, ok := w.header["Date"]; !ok {
		w.header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}
	w.length = -1
	if length, err := strconv.ParseInt(w.header.Get("Content-Length"), 10, 64); err == nil && length >= 0 {
		w.length = length
	} else {
		w.header.Del("Content-Length")
	}
}

// takeOver takes the stream from http3 if the order of the header is known.
func (w *http3Answer) takeOver() {
	if w.order.Fields(w.header, 3) == nil {
		return
	}
	streamer, ok := w.http3.(http3.HTTPStreamer)
	if !ok || !w.streams.some.Load() {
		return
	}
	taken, err := streamer.HTTPStream()
	if err != nil {
		return
	}
	stream, ok := w.streams.streams.Load(taken.Context())
	if !ok { // the visitor wants no answer any more
		taken.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		taken.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		panic(http.ErrAbortHandler)
	}
	w.stream, w.taken = stream.(*quic.Stream), taken
}

func (w *http3Answer) native() bool { return w.http3 != nil && w.stream == nil }

func (w *http3Answer) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.nameType(p)
		w.WriteHeader(http.StatusOK)
	}
	switch {
	case w.native():
		return w.http3.Write(p)
	case !bodyAllowed(w.status):
		return 0, http.ErrBodyNotAllowed
	case w.length >= 0 && w.written+int64(len(p)) > w.length:
		return 0, http.ErrContentLength
	case w.head:
		w.written += int64(len(p))
		return len(p), nil
	case !w.sent && len(w.page)+len(p) < maxHeldPage:
		w.page = append(w.page, p...)
		w.written += int64(len(p))
		return len(p), nil
	}
	if err := w.sendHeader(); err != nil {
		return 0, err
	}
	n, err := w.sendData(p)
	w.written += int64(n)
	return n, err
}

func bodyAllowed(status int) bool {
	return status >= http.StatusOK && status != http.StatusNoContent && status != http.StatusNotModified
}

// nameType guesses the type of a page that has none, as every server in Go.
func (w *http3Answer) nameType(p []byte) {
	if _, ok := w.header["Content-Type"]; !ok && len(p) > 0 && w.header.Get("Content-Encoding") == "" {
		w.header.Set("Content-Type", http.DetectContentType(p))
	}
}

// sendHeader sends the header, if it is not sent, and what there is of the page.
// Like the writes below it goes on where one that failed has stopped: a visitor
// who is only slow lets the deadline pass more than once.
func (w *http3Answer) sendHeader() error {
	if !w.sent {
		w.nameType(w.page)
		w.trailers = announcedTrailers(w.header)
		fields := []qpack.HeaderField{{Name: ":status", Value: strconv.Itoa(w.status)}}
		for _, f := range w.order.Fields(w.header, 3) {
			if !strings.HasPrefix(f.Name, http.TrailerPrefix) && !slices.Contains(w.trailers, f.Name) {
				fields = append(fields, qpack.HeaderField{Name: strings.ToLower(f.Name), Value: f.Value})
			}
		}
		w.frame = appendHeadersFrame(w.frame, fields)
		if len(w.page) > 0 {
			w.frame = quicvarint.Append(append(w.frame, frameTypeData), uint64(len(w.page)))
			w.frame = append(w.frame, w.page...)
			w.page = nil
		}
		w.sent = true
	}
	return w.sendFrame()
}

func (w *http3Answer) sendFrame() error {
	if len(w.frame) == 0 {
		return nil
	}
	n, err := w.stream.Write(w.frame)
	w.frame = w.frame[n:]
	return err
}

func (w *http3Answer) sendData(p []byte) (written int, err error) {
	for written < len(p) {
		if w.dataFrame == 0 {
			w.dataFrame = len(p) - written
			w.frame = quicvarint.Append(append(w.frame, frameTypeData), uint64(w.dataFrame))
		}
		if err := w.sendFrame(); err != nil {
			return written, err
		}
		n, err := w.stream.Write(p[written:][:min(len(p)-written, w.dataFrame)])
		written += n
		w.dataFrame -= n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

func appendHeadersFrame(b []byte, fields []qpack.HeaderField) []byte {
	var block bytes.Buffer
	encoder := qpack.NewEncoder(&block)
	for _, f := range fields {
		encoder.WriteField(f) // to memory
	}
	b = quicvarint.Append(append(b, frameTypeHeaders), uint64(block.Len()))
	return append(b, block.Bytes()...)
}

func (w *http3Answer) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.native() {
		return http.NewResponseController(w.http3).Flush()
	}
	return w.sendHeader()
}

func (w *http3Answer) Flush() { w.FlushError() }

// Finish sends what is left when the handler has returned. A page that ends before
// its header was sent gets its length.
func (w *http3Answer) Finish() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.native() {
		if answer, ok := w.http3.(interface{ Finish() error }); ok {
			return answer.Finish()
		}
		return w.FlushError()
	}
	if _, ok := w.header["Content-Length"]; !ok && !w.sent && bodyAllowed(w.status) {
		w.header.Set("Content-Length", strconv.FormatInt(w.written, 10))
	}
	return w.sendHeader()
}

// SetReadDeadline may be called beside the answer, by who reads the upload.
func (w *http3Answer) SetReadDeadline(t time.Time) error {
	if w.http3 != nil {
		return http.NewResponseController(w.http3).SetReadDeadline(t)
	}
	return w.stream.SetReadDeadline(t)
}

func (w *http3Answer) SetWriteDeadline(t time.Time) error {
	if w.stream != nil {
		return w.stream.SetWriteDeadline(t)
	}
	return http.NewResponseController(w.http3).SetWriteDeadline(t)
}

// HTTPStream gives the stream of a request without an answer away.
func (w *http3Answer) HTTPStream() (*http3.Stream, error) {
	if streamer, ok := w.http3.(http3.HTTPStreamer); ok && w.stream == nil {
		return streamer.HTTPStream()
	}
	return nil, errors.New("the answer has begun")
}

// ends returns by what the stream has to be ended: http3 keeps one that it has read
// until it learns of the end.
func (w *http3Answer) ends() interface {
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
	Close() error
} {
	if w.taken != nil {
		return w.taken
	}
	return w.stream
}

// Reset ends an answer that http3 does not write, and reports whether it is one.
func (w *http3Answer) Reset(code http3.ErrCode) bool {
	if w.stream == nil {
		return false
	}
	if !w.over {
		w.over = true
		w.ends().CancelRead(quic.StreamErrorCode(code))
		w.ends().CancelWrite(quic.StreamErrorCode(code))
	}
	return true
}

// HangUp has the stream reset when the handler gives up.
func (w *http3Answer) HangUp() {
	w.hungUp = w.status == 0 && (w.streams == nil || !w.streams.caddy.Load())
}

// finish is deferred by who made the answer. http3 ends its own.
func (w *http3Answer) finish() {
	if w.hungUp && !w.served {
		if w.Reset(http3.ErrCodeGeneralProtocolError) {
			return
		}
		if stream, err := w.HTTPStream(); err == nil {
			if p := recover(); p != http.ErrAbortHandler {
				panic(p)
			}
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeGeneralProtocolError))
			stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeGeneralProtocolError))
		}
		return
	}
	if w.stream == nil || w.over {
		return
	}
	if !w.served {
		w.Reset(http3.ErrCodeInternalError)
		return
	}
	if err := w.Finish(); err != nil || w.dataFrame > 0 {
		w.Reset(http3.ErrCodeRequestCanceled)
		return
	}
	var trailers []qpack.HeaderField
	for _, name := range w.trailers {
		for _, value := range w.header[name] {
			trailers = append(trailers, qpack.HeaderField{Name: strings.ToLower(name), Value: value})
		}
	}
	for name, values := range w.header {
		if name, ok := strings.CutPrefix(name, http.TrailerPrefix); ok && httpguts.ValidTrailerHeader(name) {
			for _, value := range values {
				trailers = append(trailers, qpack.HeaderField{Name: strings.ToLower(name), Value: value})
			}
		}
	}
	if len(trailers) > 0 {
		w.frame = appendHeadersFrame(w.frame, trailers)
		w.sendFrame() // or the stream ends in the middle of them
	}
	w.ends().CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError)) // nothing if all was read
	w.ends().Close()
}

// announcedTrailers returns the names in the Trailer header.
func announcedTrailers(header http.Header) (names []string) {
	for _, v := range header["Trailer"] {
		for name := range strings.SplitSeq(v, ",") {
			if name = http.CanonicalHeaderKey(strings.TrimSpace(name)); httpguts.ValidTrailerHeader(name) {
				names = append(names, name)
			}
		}
	}
	return names
}
