package masque

import (
	"context"
	gotls "crypto/tls"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/hysteria"
)

const (
	// As nginx leaves its visitors.
	firstRequestTimeout = 60 * time.Second // for the TLS handshake, then for the first request
	siteIdleTimeout     = 75 * time.Second // after an answer
	stallTimeout        = 60 * time.Second // between two reads of a body or writes of an answer
	stallStep           = 5 * time.Second  // how often it is noticed that a write goes on

	// As Caddy does, for a site that says it is one.
	caddyPrefaceTimeout = 10 * time.Second // for the client preface of HTTP/2
	caddyIdleTimeout    = 5 * time.Minute  // after it, or after an answer
)

// newMasquerade returns the web server that answers everyone but the users, or
// nil if the config has none.
func newMasquerade(ctx context.Context, config *Masquerade) (http.Handler, error) {
	if config == nil || config.Type == "" {
		return nil, nil
	}
	site, err := hysteria.NewMasquerade(ctx, &hysteria.Config{
		MasqType:             config.Type,
		MasqFile:             config.File,
		MasqUrl:              config.Url,
		MasqUrlRewriteHost:   config.UrlRewriteHost,
		MasqUrlXForwarded:    config.UrlXForwarded,
		MasqUrlInsecure:      config.UrlInsecure,
		MasqString:           config.String_,
		MasqStringHeaders:    config.StringHeaders,
		MasqStringStatusCode: config.StringStatusCode,
	})
	if err != nil {
		return nil, err
	}
	result := &webSite{dial: siteDialer(config)}
	if strings.EqualFold(config.Type, "string") {
		for name, value := range config.StringHeaders {
			if strings.EqualFold(name, "Server") {
				result.learn(http.Header{"Server": {value}})
			}
		}
	}
	connect := site
	proxy, proxied := site.(*httputil.ReverseProxy)
	if proxied {
		proxy.ErrorLog = log.New(io.Discard, "", 0)
		proxy.Transport = connectionTransport{proxy.Transport}
		proxy.ModifyResponse = func(rsp *http.Response) error {
			nameConnection(rsp)
			result.learn(rsp.Header)
			return nil
		}
		siteError := proxy.ErrorHandler
		proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				// The visitor has left or the listener is closing. Returning would
				// end the answer as an empty 200.
				panic(http.ErrAbortHandler)
			}
			w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
			w.Header().Set("Content-Length", "0")
			siteError(w, r, err)
		}
		connect = &httputil.ReverseProxy{
			Rewrite:        proxy.Rewrite,
			Transport:      connectTransport{proxy.Transport},
			BufferPool:     proxy.BufferPool,
			ErrorLog:       proxy.ErrorLog,
			ModifyResponse: proxy.ModifyResponse,
			ErrorHandler:   proxy.ErrorHandler,
		}
	}
	result.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !proxied && r.ProtoMajor >= 2 {
			page := &pageWriter{ResponseWriter: w}
			defer page.finish()
			w = page
		}
		if proxied {
			w.Header()["Content-Type"] = nil // the server would guess one the site did not give
		}
		ctx := r.Context()
		if ctx.Value(http.ServerContextKey) == nil {
			// ReverseProxy passes an answer the site broke off as a whole one
			// unless it runs in a server, which it knows by this key.
			ctx = context.WithValue(ctx, http.ServerContextKey, (*http.Server)(nil))
		}
		if r.ProtoMajor == 1 {
			ctx = context.WithValue(ctx, siteConnectionKey{}, new(string))
		}
		r = r.Clone(ctx)
		if r.Method != http.MethodConnect {
			if r.Body != nil {
				// Closing the body of the HTTP/2 server resets the stream, and the
				// proxy closes it when the site answers before the upload ends.
				r.Body = io.NopCloser(r.Body)
			}
			site.ServeHTTP(w, r)
			return
		}
		// What belongs to the tunnel stays here, a mistyped password above all.
		r.Header = http.Header{"User-Agent": r.Header["User-Agent"]}
		r.Body = http.NoBody
		r.ContentLength = 0
		if proxied {
			// ReverseProxy refuses CONNECT itself, with an empty 502. The site is
			// asked instead: connectTransport puts the method back.
			r.Method = http.MethodGet
		}
		connect.ServeHTTP(w, r)
	})
	result.Handler = limitHTTP3(result.Handler)
	return result, nil
}

// webSite is a masquerade that remembers which server the site says it is.
type webSite struct {
	http.Handler
	dial  func(context.Context) (net.Conn, error) // nil if the site is only asked, by Handler
	caddy atomic.Bool
}

// learn looks at the header of an answer. Caddy leaves its name out of what it has
// from another server, but for Via. An answer without a name tells nothing.
func (s *webSite) learn(header http.Header) {
	server := header.Get("Server")
	for _, via := range header["Via"] {
		if strings.HasSuffix(via, " Caddy") {
			server = "Caddy"
		}
	}
	if server != "" {
		s.caddy.Store(strings.HasPrefix(server, "Caddy"))
	}
}

// idleTimeout returns how long a connection stays open after an answer.
func (l *Listener) idleTimeout() time.Duration {
	if l.siteIsCaddy() {
		return caddyIdleTimeout
	}
	return siteIdleTimeout
}

// idleReason returns what HTTP/3 clients are told when it has passed.
func (l *Listener) idleReason() string {
	if l.siteIsCaddy() {
		return "idle timeout"
	}
	return "keepalive timeout"
}

func (l *Listener) siteIsCaddy() bool {
	site, ok := l.masquerade.(*webSite)
	return ok && site.caddy.Load()
}

// visitorIdle closes a connection on which nothing was asked for the time of the
// site. http3.Server has such a timer, but with one time for all.
type visitorIdle struct {
	timeout func(asked bool) time.Duration
	leave   func()

	mu      sync.Mutex
	streams int
	asked   bool      // something was asked before
	since   time.Time // when the last stream ended, or the connection began
	over    bool      // the connection is closed, or belongs to a user
	left    bool      // leave was called
	timer   *time.Timer
}

type visitorIdleKey struct{}

func newVisitorIdle(timeout func(asked bool) time.Duration, leave func()) *visitorIdle {
	v := &visitorIdle{timeout: timeout, leave: leave, since: time.Now()}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.timer = time.AfterFunc(v.next(), v.check)
	return v
}

// next returns, with mu held, when to look again. The time can change while a
// connection is idle: another visitor's answer tells what the site is. So it
// looks again after the shortest of them.
func (v *visitorIdle) next() time.Duration {
	return min(v.timeout(v.asked)-time.Since(v.since), caddyPrefaceTimeout)
}

func (v *visitorIdle) check() {
	v.mu.Lock()
	if v.over || v.streams > 0 {
		v.mu.Unlock()
		return
	}
	if next := v.next(); next > 0 {
		v.timer.Reset(next)
		v.mu.Unlock()
		return
	}
	v.over, v.left = true, true
	v.mu.Unlock()
	v.leave()
}

// begin notes a request and reports whether it may be answered: not on a
// connection that is being closed.
func (v *visitorIdle) begin() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.streams++
	v.asked = true
	v.timer.Stop()
	return !v.left
}

func (v *visitorIdle) end() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.streams--; v.streams == 0 {
		v.restart()
	}
}

// restart begins the wait anew, with mu held.
func (v *visitorIdle) restart() {
	if !v.over {
		v.since = time.Now()
		v.timer.Reset(v.next())
	}
}

// stop ends the watch: the connection is closed, or carries a tunnel. Whoever
// has opened one is a user, also after it.
func (v *visitorIdle) stop() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.over = true
	v.timer.Stop()
}

// writePatiently writes p as long as some of it is taken in every stallTimeout,
// and until end if there is one. How much was taken shows only when a write
// returns, so each has stallStep.
func writePatiently(p []byte, end func() time.Time, setDeadline func(time.Time), write func([]byte) (int, error)) (written int, err error) {
	for taken := time.Now(); ; {
		setDeadline(time.Now().Add(stallStep))
		n, err := write(p[written:])
		written += n
		if n > 0 {
			taken = time.Now()
		}
		if written == len(p) || !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(taken) >= stallTimeout {
			return written, err
		}
		if end := end(); !end.IsZero() && !time.Now().Before(end) {
			return written, err
		}
	}
}

// visitorConn lies under the TLS of a visitor and closes the connection if the
// visitor takes nothing for stallTimeout. A slow one takes a little each time.
type visitorConn struct {
	net.Conn
	// resumes is set if Conn says how much it took of a write that a deadline
	// has cut. A mask may have sent a part and not say so: over it a write is
	// never repeated and has stallTimeout in all.
	resumes bool
	user    atomic.Bool // no limit: a tunnel was opened

	mu      sync.Mutex // for the write deadline of Conn
	end     time.Time  // the deadline that was set from above
	step    time.Time  // the one of the write at work
	writing bool
}

func newVisitorConn(conn net.Conn) *visitorConn {
	resumes := false
	if socket, ok := conn.(syscall.Conn); ok {
		// A PROXY header inside a mask leaves the method, which then fails.
		_, err := socket.SyscallConn()
		resumes = err == nil
	}
	return &visitorConn{Conn: conn, resumes: resumes}
}

// visitorConnOf returns the visitorConn that conn runs over, or nil.
func visitorConnOf(conn net.Conn) *visitorConn {
	for {
		switch c := conn.(type) {
		case *visitorConn:
			return c
		case interface{ NetConn() net.Conn }:
			conn = c.NetConn()
		default:
			return nil
		}
	}
}

func (c *visitorConn) NetConn() net.Conn { return c.Conn }

func (c *visitorConn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *visitorConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end = t
	return c.apply()
}

// apply sets the earlier of the two deadlines, with mu held.
func (c *visitorConn) apply() error {
	if c.writing && (c.end.IsZero() || c.step.Before(c.end)) {
		return c.Conn.SetWriteDeadline(c.step)
	}
	return c.Conn.SetWriteDeadline(c.end)
}

// limit sets the deadline of a write at work, if the visitor is no user.
func (c *visitorConn) limit(writing bool, step time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writing, c.step = writing && !c.user.Load(), step
	c.apply()
}

// open lifts the limit, also from a write at work: a tunnel was opened.
func (c *visitorConn) open() {
	c.user.Store(true)
	c.limit(false, time.Time{})
}

// Write leaves the deadline that was set, and is bound by it as well: closing a
// TLS connection sets one for its last alert.
func (c *visitorConn) Write(p []byte) (int, error) {
	if c.user.Load() {
		return c.Conn.Write(p)
	}
	defer c.limit(false, time.Time{})
	if !c.resumes {
		c.limit(true, time.Now().Add(stallTimeout))
		return c.Conn.Write(p)
	}
	end := func() time.Time {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.end
	}
	return writePatiently(p, end, func(t time.Time) { c.limit(true, t) }, c.Conn.Write)
}

// pageWriter gives the answers over HTTP/2 and HTTP/3 the headers net/http
// adds: Date, a guessed Content-Type and the length of a short answer. http3
// itself guesses no type for a long answer or one to HEAD.
type pageWriter struct {
	http.ResponseWriter
	status int
	page   []byte
	sent   bool
}

const maxPage = 2048 // as net/http

func (w *pageWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *pageWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if !w.sent && len(w.page)+len(p) <= maxPage {
		w.page = append(w.page, p...)
		return len(p), nil
	}
	if !w.sent {
		w.send(append(w.page, p[:min(len(p), 512)]...))
		if len(w.page) > 0 {
			if _, err := w.ResponseWriter.Write(w.page); err != nil {
				return 0, err
			}
		}
	}
	return w.ResponseWriter.Write(p)
}

func (w *pageWriter) send(start []byte) {
	w.sent = true
	header := w.Header()
	if _, ok := header["Date"]; !ok {
		header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}
	if _, ok := header["Content-Type"]; !ok && len(start) > 0 && header.Get("Content-Encoding") == "" && bodyAllowed(w.status) {
		header.Set("Content-Type", http.DetectContentType(start))
	}
	w.ResponseWriter.WriteHeader(w.status)
}

func (w *pageWriter) finish() {
	if w.sent {
		return
	}
	w.WriteHeader(http.StatusOK)
	header := w.Header()
	if _, ok := header["Content-Length"]; !ok && bodyAllowed(w.status) {
		header.Set("Content-Length", strconv.Itoa(len(w.page)))
	}
	w.send(w.page)
	if len(w.page) > 0 {
		w.ResponseWriter.Write(w.page)
	}
}

// connectTransport sends its requests as CONNECT.
type connectTransport struct {
	http.RoundTripper
}

func (t connectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Method = http.MethodConnect
	rsp, err := t.RoundTripper.RoundTrip(r)
	if err != nil || rsp.StatusCode < 200 || rsp.StatusCode > 299 {
		return rsp, err
	}
	// To whoever asked, a 2xx is an open tunnel.
	rsp.Body.Close()
	body := http.StatusText(http.StatusMethodNotAllowed) + "\n"
	rsp.StatusCode = http.StatusMethodNotAllowed
	rsp.Header = http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Date": rsp.Header["Date"], "Server": rsp.Header["Server"]}
	rsp.Body = io.NopCloser(strings.NewReader(body))
	rsp.ContentLength = int64(len(body))
	return rsp, nil
}

func connectionState(conn net.Conn) *gotls.ConnectionState {
	if conn, ok := conn.(interface{ ConnectionState() gotls.ConnectionState }); ok {
		state := conn.ConnectionState()
		return &state
	}
	return nil
}

// serveHTTP1 serves one connection of a visitor and returns when it is closed.
func serveHTTP1(ctx context.Context, conn net.Conn, handler http.Handler, idleTimeout func() time.Duration) {
	state := connectionState(conn)
	l := &oneConnListener{conn: &notifyConn{Conn: conn, closed: make(chan struct{})}}
	var server *http.Server
	server = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.TLS = state
			if r.Body != http.NoBody {
				body := &timedBody{ReadCloser: r.Body, conn: http.NewResponseController(w)}
				body.extend() // also, once, for all the server itself reads of a body left unread
				r.Body = body
			}
			handler.ServeHTTP(w, r)
		}),
		DisableGeneralOptionsHandler: true, // the site answers OPTIONS *
		ReadHeaderTimeout:            firstRequestTimeout,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateIdle { // the answer may have told what the site is
				server.IdleTimeout = idleTimeout()
			}
		},
		BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog:    log.New(io.Discard, "", 0),
	}
	server.Serve(l)
	<-l.conn.closed
}

// timedBody ends the connection of a visitor who stops in the middle of an
// upload. After the body there is no deadline, not even if it is read past its
// end: net/http keeps reading to learn that the visitor has left, and the
// answer may take long.
type timedBody struct {
	io.ReadCloser
	conn    *http.ResponseController
	stalled *atomic.Bool // set when the visitor has stopped, if not nil

	mu    sync.Mutex
	ended bool // no more is wanted of the body
}

func (b *timedBody) setDeadline(t time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ended {
		b.conn.SetReadDeadline(t)
	}
}

func (b *timedBody) extend() { b.setDeadline(time.Now().Add(stallTimeout)) }

// abort ends the Read at work and all that follow. Whoever sends the body to the
// site over HTTP/2 waits for it even when the request is cancelled.
func (b *timedBody) abort() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ended = true
	b.conn.SetReadDeadline(time.Now())
}

func (b *timedBody) Read(p []byte) (int, error) {
	b.extend()
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.setDeadline(time.Time{})
	}
	if b.stalled != nil && errors.Is(err, os.ErrDeadlineExceeded) {
		b.stalled.Store(true)
	}
	return n, err
}

// limitHTTP3 resets the stream of a visitor who stops in the middle of an upload,
// or takes nothing of the answer for stallTimeout. HTTP/2 has this in its server,
// HTTP/1.1 below it.
func limitHTTP3(site http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 {
			site.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		answer := &http3Answer{ResponseWriter: w, stream: http.NewResponseController(w), cancel: cancel}
		defer answer.finish()
		r = r.WithContext(ctx)
		if r.Body != nil && r.Body != http.NoBody && r.Method != http.MethodConnect {
			answer.body = &timedBody{ReadCloser: r.Body, conn: answer.stream, stalled: &answer.stalled}
			r.Body = answer.body
		}
		site.ServeHTTP(answer, r)
		answer.served = true
	})
}

// http3Answer is the answer to a visitor over HTTP/3.
type http3Answer struct {
	http.ResponseWriter
	stream  *http.ResponseController
	cancel  context.CancelFunc // of the request to the site
	body    *timedBody         // what the visitor uploads, or nil
	stalled atomic.Bool
	started bool
	served  bool // the handler has returned and not panicked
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
// be written at once, and what is left of one breaks the answer.
func (w *http3Answer) WriteHeader(status int) {
	if w.stalled.Load() || status < http.StatusOK {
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
	written, err = writePatiently(p, func() time.Time { return time.Time{} }, func(t time.Time) { w.stream.SetWriteDeadline(t) }, w.ResponseWriter.Write)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		w.stall()
	}
	return written, err
}

func (w *http3Answer) FlushError() error {
	if w.stalled.Load() {
		return os.ErrDeadlineExceeded
	}
	w.started = true
	w.stream.SetWriteDeadline(time.Now().Add(stallTimeout))
	err := w.stream.Flush()
	if errors.Is(err, os.ErrDeadlineExceeded) {
		w.stall()
	}
	return err
}

func (w *http3Answer) Flush() { w.FlushError() }

// finish is deferred by the handler.
func (w *http3Answer) finish() {
	if w.served && w.started {
		w.FlushError() // the server would do it, and report a stall in its own way
	}
	w.stream.SetWriteDeadline(time.Now().Add(stallTimeout)) // for the trailers
	if !w.stalled.Load() {
		return
	}
	if p := recover(); p != nil && p != http.ErrAbortHandler {
		panic(p)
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

type notifyConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

type oneConnListener struct {
	conn     *notifyConn
	accepted bool
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.accepted {
		return nil, io.EOF
	}
	l.accepted = true
	return l.conn, nil
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
