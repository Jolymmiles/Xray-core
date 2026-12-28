package masque

import (
	"context"
	gotls "crypto/tls"
	go_errors "errors"
	"io"
	stdnet "net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/hysteria"
)

const (
	siteDialTimeout = 10 * time.Second
	// How long a visitor may go on sending after the answer that ended his
	// connection, as nginx has it. Closing at once could cost him the answer.
	lingerTimeout = 5 * time.Second
	// How long the site may be silent before its answer counts as whole, for a visitor who
	// has ended his side of TLS.
	answerPause = 200 * time.Millisecond
)

// siteDialer returns what connects to the site of a masquerade that can be handed
// the connections of HTTP/1.1 visitors, or nil if it is reached over a proxy or has
// its pages under a path or a query. host is the one of its url.
func siteDialer(config *Masquerade) (dial func(context.Context) (net.Conn, error), host string) {
	if !strings.EqualFold(config.Type, "proxy") {
		return nil, ""
	}
	u, err := url.Parse(config.Url)
	if err != nil {
		return nil, ""
	}
	network, address, host := "unix", u.Path, "localhost"
	var tlsConfig *gotls.Config
	switch u.Scheme {
	case "", "unix":
	case "http", "https":
		if strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" || u.ForceQuery {
			return nil, ""
		}
		if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); proxy != nil || err != nil {
			return nil, ""
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
		host = u.Host
		if u.Scheme == "https" { // a site for HTTP/2 only is asked for each request
			tlsConfig = &gotls.Config{InsecureSkipVerify: config.UrlInsecure}
		}
		network, address = "tcp", net.JoinHostPort(u.Hostname(), port)
	default:
		return nil, ""
	}
	dialer := &net.Dialer{Timeout: siteDialTimeout}
	if tlsConfig != nil {
		secure := &hysteria.HTTP1Dialer{Dial: dialer.DialContext, Config: tlsConfig}
		return func(ctx context.Context) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, siteDialTimeout)
			defer cancel()
			return secure.DialContext(ctx, network, address)
		}, host
	}
	return func(ctx context.Context) (net.Conn, error) { return dialer.DialContext(ctx, network, address) }, host
}

// handHTTP1 hands the connection of a visitor to the site, which says all there
// is to say on it, and returns when it is closed. It reports whether the site was
// there. No tunnel begins over HTTP/1.1, so nothing has to be looked at.
func (s *webSite) handHTTP1(ctx context.Context, conn net.Conn) bool {
	if s.dial == nil {
		return false
	}
	site, err := s.dial(ctx)
	if err != nil {
		if ctx.Err() == nil {
			errors.LogErrorInner(ctx, err, "MASQUE: the masqueraded site is not there")
		}
		return false
	}
	defer site.Close()
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { site.Close() })() // which may take nothing more
	answered := &answerReader{Reader: site, begun: make(chan struct{}), spoke: make(chan struct{}, 1)}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		visitor := &failingReader{Reader: &prefaceReader{Reader: conn}, waits: &answered.awaited}
		err := s.pass(site, visitor, conn, answered.switched)
		if visitor.err != nil {
			breakOff(site) // or a part of an upload would look whole
			return
		}
		if err == errUnclearRequest {
			io.Copy(io.Discard, conn) // until the site has refused it
		} else if err == nil && string(visitor.last) == "\r\n\r\n" {
			answered.await(conn)
		}
		closeWrite(site) // which may have its answer under way, also if it takes no more
	}()
	_, err = io.Copy(conn, answered)
	answered.finish()
	if err != nil && !closedEarly(err) {
		breakOff(conn) // or a part of the answer would look whole
		<-sent
		return true
	}
	conn.SetReadDeadline(time.Now().Add(lingerTimeout))
	site.SetWriteDeadline(time.Now().Add(lingerTimeout)) // it may read no more
	closeWrite(conn)
	<-sent // the site reads on for a while, or has closed
	return true
}

// pass sends the site what the visitor says.
func (s *webSite) pass(site io.Writer, visitor io.Reader, conn net.Conn, switched func() bool) error {
	if !s.forwarded && s.host == "" {
		_, err := io.Copy(site, visitor)
		return err
	}
	editor := requestEditor{host: s.host}
	if s.forwarded {
		host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		if err != nil {
			host = "unknown"
		}
		editor.forwardedFor = host
	}
	return editor.copy(site, visitor, switched)
}

// answerReader looks at the beginning of what the site says.
type answerReader struct {
	io.Reader
	begun   chan struct{} // closed when enough has come, or no more will
	awaited atomic.Bool   // the visitor has said something since
	spoke   chan struct{} // gets one when the site has said something, or ends
	status  []byte
	done    bool
}

const switchingProtocols = "HTTP/1.1 101"

func (r *answerReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.awaited.Store(false)
	}
	select {
	case r.spoke <- struct{}{}:
	default:
	}
	if !r.done {
		r.status = append(r.status, p[:min(n, len(switchingProtocols)-len(r.status))]...)
		if len(r.status) == len(switchingProtocols) || err != nil {
			r.finish()
		}
	}
	return n, err
}

// finish is called by who reads.
func (r *answerReader) finish() {
	if !r.done {
		r.done = true
		close(r.begun)
	}
}

func (r *answerReader) switched() bool {
	<-r.begun
	return string(r.status) == switchingProtocols
}

// closedEarly reports whether err says that the site has closed its Unix socket before
// it had read all. What it wrote has come all the same: these sockets have no reset.
func closedEarly(err error) bool {
	var opErr *stdnet.OpError
	return go_errors.As(err, &opErr) && opErr.Net == "unix" && go_errors.Is(err, syscall.ECONNRESET)
}

// await lets a visitor who has ended his side of TLS, but not of TCP, have the answer
// to his last request. nginx looks for the end of TCP only while it waits for its
// application, and then gives none; it closes when the answer is out.
func (r *answerReader) await(conn net.Conn) {
	c, ok := conn.(interface{ NetConn() net.Conn })
	if !ok {
		return
	}
	select {
	case <-r.spoke: // to an earlier request, unless awaited says otherwise
	default:
	}
	if !r.awaited.Load() {
		return
	}
	ended := make(chan struct{})
	go func() { // until the connection is closed
		defer close(ended)
		io.Copy(io.Discard, c.NetConn())
	}()
	for quiet := (<-chan time.Time)(nil); ; {
		select {
		case <-ended:
			return
		case <-quiet:
			return
		case <-r.spoke:
			quiet = time.After(answerPause)
		}
	}
}

// failingReader keeps the error of a read, apart from the end, and the last bytes, and
// notes in waits that something was read.
type failingReader struct {
	io.Reader
	waits *atomic.Bool
	last  []byte // up to four
	err   error
}

func (r *failingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.waits.Store(true)
		r.last = append(r.last, p[max(0, n-4):n]...)
		r.last = r.last[max(0, len(r.last)-4):]
	}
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
