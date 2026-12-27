package masque

import (
	"context"
	gotls "crypto/tls"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"golang.org/x/net/http/httpguts"
)

const (
	// As nginx leaves its visitors.
	firstRequestTimeout = 60 * time.Second // for the TLS handshake, then for the first request
	siteIdleTimeout     = 75 * time.Second // after an answer
	stallTimeout        = 60 * time.Second // between two reads of a body or writes of an answer

	// As Caddy does, for a site that says it is one.
	caddyPrefaceTimeout = 10 * time.Second // for the client preface of HTTP/2
	caddyIdleTimeout    = 5 * time.Minute  // after it, or after an answer
	siteWriteSize       = 32 << 10         // as httputil.ReverseProxy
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
	result := new(webSite)
	connect := site
	proxy, proxied := site.(*httputil.ReverseProxy)
	if proxied {
		proxy.ErrorLog = log.New(io.Discard, "", 0)
		proxy.ModifyResponse = func(rsp *http.Response) error {
			result.caddy.Store(strings.HasPrefix(rsp.Header.Get("Server"), "Caddy"))
			return dropMalformedNames(rsp)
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
		ctx := r.Context()
		if ctx.Value(http.ServerContextKey) == nil {
			// ReverseProxy passes an answer the site broke off as a whole one
			// unless it runs in a server, which it knows by this key.
			ctx = context.WithValue(ctx, http.ServerContextKey, (*http.Server)(nil))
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
	return result, nil
}

// webSite is a masquerade that remembers which server the site says it is.
type webSite struct {
	http.Handler
	caddy atomic.Bool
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

// visitorIdle closes an HTTP/3 connection on which nothing was asked for the
// time of the site. http3.Server has such a timer, but with one time for all.
type visitorIdle struct {
	mu      sync.Mutex
	streams int
	since   time.Time // when the last stream ended
	timeout func() time.Duration
	timer   *time.Timer
}

type visitorIdleKey struct{}

func newVisitorIdle(timeout func() time.Duration, leave func()) *visitorIdle {
	v := &visitorIdle{timeout: timeout, since: time.Now()}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.timer = time.AfterFunc(timeout(), func() {
		v.mu.Lock()
		idle := v.streams == 0
		left := v.timeout() - time.Since(v.since) // longer since the site has answered
		if idle && left > 0 {
			v.timer.Reset(left)
			idle = false
		}
		v.mu.Unlock()
		if idle {
			leave()
		}
	})
	return v
}

func (v *visitorIdle) begin() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.streams++
	v.timer.Stop()
}

func (v *visitorIdle) end() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.streams--; v.streams == 0 {
		v.since = time.Now()
		v.timer.Reset(v.timeout())
	}
}

// dropMalformedNames leaves out the headers and trailers whose names Go's client
// accepts with a space in them, as net/http's own server does. Over HTTP/2 and
// HTTP/3 such a name makes the whole answer malformed.
func dropMalformedNames(rsp *http.Response) error {
	malformed := func(name string, _ []string) bool { return !httpguts.ValidHeaderFieldName(name) }
	maps.DeleteFunc(rsp.Header, malformed)
	maps.DeleteFunc(rsp.Trailer, malformed) // so far the announced names
	if rsp.StatusCode != http.StatusSwitchingProtocols {
		rsp.Body = &trailedBody{ReadCloser: rsp.Body, ended: func() { maps.DeleteFunc(rsp.Trailer, malformed) }}
	}
	return nil
}

// trailedBody calls ended at the end of the body, when the trailers are there.
type trailedBody struct {
	io.ReadCloser
	ended func()
}

func (b *trailedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.ended()
	}
	return n, err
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
func serveHTTP1(ctx context.Context, conn net.Conn, handler http.Handler, idleTimeout time.Duration) {
	state := connectionState(conn)
	l := &oneConnListener{conn: &notifyConn{Conn: conn, closed: make(chan struct{})}}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.TLS = state
			if r.Body != http.NoBody {
				body := &timedBody{ReadCloser: r.Body, conn: http.NewResponseController(w)}
				body.extend() // also, once, for all the server itself reads of a body left unread
				r.Body = body
			}
			handler.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: firstRequestTimeout,
		IdleTimeout:       idleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          log.New(io.Discard, "", 0),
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
	conn *http.ResponseController
}

func (b *timedBody) extend() { b.conn.SetReadDeadline(time.Now().Add(stallTimeout)) }

func (b *timedBody) Read(p []byte) (int, error) {
	b.extend()
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.conn.SetReadDeadline(time.Time{})
	}
	return n, err
}

type notifyConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *notifyConn) Write(p []byte) (int, error) { return writeToVisitor(c.Conn, p) }

// writeToVisitor gives every piece its own time, so that only a visitor who takes
// nothing runs out of it. No deadline stays behind: crypto/tls also writes on its
// own, and once such a write fails the connection sends nothing more.
func writeToVisitor(conn net.Conn, p []byte) (written int, err error) {
	defer conn.SetWriteDeadline(time.Time{})
	for {
		conn.SetWriteDeadline(time.Now().Add(stallTimeout))
		n, err := conn.Write(p[written:min(written+siteWriteSize, len(p))])
		written += n
		if err != nil || written == len(p) {
			return written, err
		}
	}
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
