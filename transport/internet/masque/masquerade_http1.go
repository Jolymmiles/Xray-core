package masque

import (
	"context"
	go_errors "errors"
	"io"
	stdnet "net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stall"
)

const (
	siteDialTimeout = 10 * time.Second
	// How long a visitor may go on sending after the answer that ended his
	// connection, as nginx has it. Closing at once could cost him the answer.
	lingerTimeout = 5 * time.Second
	// How long the site may be silent before it hears that a visitor has ended his side
	// of TLS, if it is unclear whether it still owes him an answer.
	answerPause = 200 * time.Millisecond
	// How long the site may neither take an upload nor say anything. nginx gives up
	// an application after 60 s and then answers, which it has to be left the time for.
	siteStallTimeout = 5 * time.Minute
)

// siteDialer returns what connects to the site of a masquerade that can be handed
// the connections of HTTP/1.1 visitors as they are, or nil: when the requests
// have to be changed on their way, or the site is reached over TLS or a proxy.
func siteDialer(config *Masquerade) func(context.Context) (net.Conn, error) {
	if !strings.EqualFold(config.Type, "proxy") || config.UrlRewriteHost || config.UrlXForwarded {
		return nil
	}
	u, err := url.Parse(config.Url)
	if err != nil {
		return nil
	}
	network, address := "unix", u.Path
	switch u.Scheme {
	case "", "unix":
	case "http":
		if strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" {
			return nil
		}
		if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); proxy != nil || err != nil {
			return nil
		}
		port := u.Port()
		if port == "" {
			port = "80"
		}
		network, address = "tcp", net.JoinHostPort(u.Hostname(), port)
	default:
		return nil
	}
	dialer := &net.Dialer{Timeout: siteDialTimeout}
	return func(ctx context.Context) (net.Conn, error) { return dialer.DialContext(ctx, network, address) }
}

// handHTTP1 hands the connection of a visitor to the site, which says all there
// is to say on it, and returns when it is closed. It reports whether the site was
// there. No tunnel begins over HTTP/1.1, so nothing has to be looked at.
func (s *webSite) handHTTP1(ctx context.Context, conn net.Conn) bool {
	if s.dial == nil {
		return false
	}
	dialed, err := s.dial(ctx)
	if err != nil {
		if ctx.Err() == nil {
			errors.LogErrorInner(ctx, err, "MASQUE: the masqueraded site is not there")
		}
		return false
	}
	site := &siteConn{Conn: dialed}
	defer site.Close()
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { site.Close() })() // which may take nothing more
	said := newExchange(s.learn)
	answered := &answerReader{Reader: site, said: said, settled: make(chan struct{}, 1)}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		visitor := &failingReader{Reader: &prefaceReader{Reader: conn}, said: said}
		upload := newUploadWriter(site, answered)
		io.Copy(upload, visitor)
		if visitor.err != nil {
			breakOff(site) // or a part of an upload would look whole
			return
		}
		s.awaitEndOfTCP(conn, answered)
		closeWrite(site) // which may have its answer under way, also if it takes no more
	}()
	if _, err := io.Copy(conn, answered); err != nil && !closedEarly(err) {
		breakOff(conn) // or a part of the answer would look whole
		breakOff(site) // which may take nothing more of an upload
		<-sent
		return true
	}
	conn.SetReadDeadline(time.Now().Add(lingerTimeout))
	site.SetWriteDeadline(time.Now().Add(lingerTimeout)) // it may read no more
	closeWrite(conn)
	<-sent // the site reads on for a while, or has closed
	return true
}

// answerReader notes what the site says, and when it is waited for.
type answerReader struct {
	io.Reader
	said    *exchange
	settled chan struct{} // gets a value when the site has said more
	asked   atomic.Int64  // when the Read that still waits began, or 0
}

func (r *answerReader) Read(p []byte) (int, error) {
	r.asked.Store(time.Now().UnixNano())
	n, err := r.Reader.Read(p)
	r.asked.Store(0)
	r.note(p[:n])
	return n, err
}

func (r *answerReader) note(p []byte) {
	r.said.answered(p)
	if len(p) > 0 {
		select {
		case r.settled <- struct{}{}:
		default:
		}
	}
}

// uploadWriter breaks off a site that takes nothing of an upload for siteStallTimeout
// while an answer has been waited for as long. Nobody reads from the visitor then, so
// it does not show when he is gone.
type uploadWriter struct {
	site     *siteConn
	answered *answerReader

	mu    sync.Mutex
	began int64 // when the Write that still waits began, or 0
	timer *time.Timer
}

func newUploadWriter(site *siteConn, answered *answerReader) *uploadWriter {
	w := &uploadWriter{site: site, answered: answered}
	w.timer = time.AfterFunc(siteStallTimeout, w.check)
	w.timer.Stop()
	return w
}

func (w *uploadWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.began = time.Now().UnixNano()
	w.timer.Reset(siteStallTimeout)
	w.mu.Unlock()
	n, err := w.site.Write(p)
	w.mu.Lock()
	w.began = 0
	w.timer.Stop()
	w.mu.Unlock()
	return n, err
}

func (w *uploadWriter) check() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.began == 0 {
		return
	}
	if left := w.left(time.Now().UnixNano()); left > 0 {
		w.timer.Reset(left)
	} else {
		breakOff(w.site)
	}
}

// left is how long to wait before looking again, or 0 when the site has had its time.
// now is from before the call, so that what happens meanwhile counts, and step is read
// before taken, which is noted before step ends.
func (w *uploadWriter) left(now int64) time.Duration {
	known := now
	if step := w.site.step.Load(); step != 0 {
		known = min(now, step) // whether it takes something in this step shows at its end
	}
	asked := w.answered.asked.Load()
	if asked == 0 { // the visitor has not taken all of the answer yet
		return siteStallTimeout
	}
	last := max(w.began, asked, w.site.taken.Load())
	if known-last >= int64(siteStallTimeout) {
		return 0
	}
	if left := siteStallTimeout - time.Duration(now-last); left > 0 {
		return left
	}
	return stall.Step // the step is over then
}

// siteConn is a connection to the site. It notes when the site last took something,
// also in the middle of a write: a site that reads slowly may need long for one. How
// much was taken shows only when a write returns, so each has stall.Step.
type siteConn struct {
	net.Conn
	taken atomic.Int64 // when the step ended in which it did
	step  atomic.Int64 // when the step that is under way began, or 0

	mu  sync.Mutex
	end time.Time // the write deadline that was set from above
}

func (c *siteConn) NetConn() net.Conn { return c.Conn }

func (c *siteConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end = t
	return c.Conn.SetWriteDeadline(t)
}

// beginStep gives a write its time and reports whether there is none after it.
func (c *siteConn) beginStep() (last bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	deadline := time.Now().Add(stall.Step)
	if last = !c.end.IsZero() && c.end.Before(deadline); last {
		deadline = c.end
	}
	c.Conn.SetWriteDeadline(deadline)
	return last
}

func (c *siteConn) Write(p []byte) (written int, err error) {
	for {
		last := c.beginStep()
		c.step.Store(time.Now().UnixNano())
		n, err := c.Conn.Write(p[written:])
		written += n
		if n > 0 {
			c.taken.Store(time.Now().UnixNano()) // or before, but it is never let go too early
		}
		c.step.Store(0)
		if written == len(p) || last || !go_errors.Is(err, os.ErrDeadlineExceeded) {
			return written, err
		}
	}
}

// awaitEndOfTCP is for a visitor who has ended his side of TLS, but may not have ended
// that of TCP. nginx then closes when it has answered him. The site here has no TLS and
// can only be told of an end of TCP, on which nginx leaves an answer it has not sent or
// not yet got, so it hears of it when it owes nothing more. If that is unclear, it does
// when it has been silent for answerPause.
// Caddy, as every server in Go, gives up its answer on either end, and hears at once.
func (s *webSite) awaitEndOfTCP(conn net.Conn, answered *answerReader) {
	c, ok := conn.(interface{ NetConn() net.Conn })
	if !ok || answered.said.owes() == owesNothing || s.caddy.Load() {
		return
	}
	ended := make(chan struct{})
	go func() { // until the connection is closed
		defer close(ended)
		io.Copy(io.Discard, c.NetConn())
	}()
	ticker := time.NewTicker(answerPause / 4)
	defer ticker.Stop()
	start := time.Now()
	for {
		select {
		case <-ended:
			return
		case <-answered.settled:
			if answered.said.owes() == owesNothing || s.caddy.Load() {
				return
			}
		case now := <-ticker.C:
			if answered.said.owes() != owesUnclear {
				continue
			}
			// Loaded after that, or it could be of the Read that has made it unclear.
			// While the visitor takes nothing the site is not asked.
			asked := answered.asked.Load()
			if asked != 0 && now.Sub(start) >= answerPause && now.UnixNano()-asked >= int64(answerPause) {
				return
			}
		}
	}
}

// closedEarly reports whether err says that the site has closed its Unix socket before
// it had read all. What it wrote has come all the same: these sockets have no reset.
func closedEarly(err error) bool {
	var opErr *stdnet.OpError
	return go_errors.As(err, &opErr) && opErr.Net == "unix" && go_errors.Is(err, syscall.ECONNRESET)
}

// failingReader notes what the visitor says, and the error of a read, apart from the end.
type failingReader struct {
	io.Reader
	said *exchange
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.said.asked(p[:n])
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// prefaceReader makes the preface of HTTP/2 at the beginning a request of HTTP/1.1.
// A site that takes HTTP/2 without TLS would answer in HTTP/2, but over TLS, on a
// connection for HTTP/1.1, it does not.
type prefaceReader struct {
	io.Reader
	held []byte // the beginning of the connection, while it can be a preface
	done bool
	err  error // that came with held
}

func (r *prefaceReader) Read(p []byte) (int, error) {
	const preface, instead = "PRI * HTTP/2.0", "PRI * HTTP/1.1"
	for !r.done {
		start := make([]byte, len(preface)-len(r.held))
		n, err := r.Reader.Read(start)
		r.held, r.err = append(r.held, start[:n]...), err
		if string(r.held) == preface {
			r.held = []byte(instead)
		} else if err == nil && strings.HasPrefix(preface, string(r.held)) {
			continue
		}
		r.done = true
	}
	if len(r.held) > 0 {
		n := copy(p, r.held)
		r.held = r.held[n:]
		return n, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	return r.Reader.Read(p)
}

// breakOff closes a connection as one that failed: without the alert that ends a
// TLS connection, and with a reset if TCP lies right under it.
func breakOff(conn net.Conn) {
	for {
		c, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		conn = c.NetConn()
	}
	if c, ok := conn.(*net.TCPConn); ok {
		c.SetLinger(0)
	}
	conn.Close()
}

// closeWrite says that nothing more comes, on every layer that can.
func closeWrite(conn net.Conn) {
	for {
		if c, ok := conn.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		c, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return
		}
		conn = c.NetConn()
	}
}

type siteConnectionKey struct{}

// connectionTransport notes, for a visitor over HTTP/1.1, what the site says
// about the connection. ReverseProxy takes it away, and Go's server says nothing
// of its own where nginx always does.
type connectionTransport struct {
	http.RoundTripper
}

func (t connectionTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rsp, err := t.RoundTripper.RoundTrip(r)
	if said, ok := r.Context().Value(siteConnectionKey{}).(*string); ok && err == nil {
		switch {
		case rsp.Close:
			*said = "close"
		case strings.EqualFold(rsp.Header.Get("Connection"), "keep-alive"),
			rsp.ProtoMajor >= 2 && strings.HasPrefix(rsp.Header.Get("Server"), "nginx"): // HTTP/2 has no such header
			*said = "keep-alive"
		}
	}
	return rsp, err
}

// nameConnection passes on what connectionTransport has noted.
func nameConnection(rsp *http.Response) {
	if said, ok := rsp.Request.Context().Value(siteConnectionKey{}).(*string); ok && *said != "" && rsp.StatusCode != http.StatusSwitchingProtocols {
		rsp.Header.Set("Connection", *said)
	}
}
