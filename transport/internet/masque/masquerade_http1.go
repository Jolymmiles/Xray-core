package masque

import (
	"context"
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
)

const (
	siteDialTimeout = 10 * time.Second
	// How long a visitor may go on sending after the answer that ended his
	// connection, as nginx has it. Closing at once could cost him the answer.
	lingerTimeout = 5 * time.Second
	// How long the site may be silent before it hears that a visitor has ended his side
	// of TLS.
	answerPause = 200 * time.Millisecond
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
	answered := &answerReader{Reader: site}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		visitor := &failingReader{Reader: &prefaceReader{Reader: conn}}
		io.Copy(site, visitor)
		if visitor.err != nil {
			breakOff(site) // or a part of an upload would look whole
			return
		}
		awaitEndOfTCP(conn, answered)
		closeWrite(site) // which may have its answer under way, also if it takes no more
	}()
	if _, err := io.Copy(conn, answered); err != nil && !closedEarly(err) {
		breakOff(conn) // or a part of the answer would look whole
		<-sent
		return true
	}
	conn.SetReadDeadline(time.Now().Add(lingerTimeout))
	closeWrite(conn)
	<-sent // the site reads on for a while, or has closed
	return true
}

// answerReader notes when it waits for the site.
type answerReader struct {
	io.Reader
	asked atomic.Int64 // when the Read that still waits began, or 0
}

func (r *answerReader) Read(p []byte) (int, error) {
	r.asked.Store(time.Now().UnixNano())
	defer r.asked.Store(0)
	return r.Reader.Read(p)
}

// awaitEndOfTCP is for a visitor who has ended his side of TLS, but may not have ended
// that of TCP. nginx then closes when it has answered him. The site here has no TLS and
// can only be told of an end of TCP, on which nginx leaves an answer it has not sent or
// not yet got, so it hears of it when it has nothing to say.
func awaitEndOfTCP(conn net.Conn, answered *answerReader) {
	c, ok := conn.(interface{ NetConn() net.Conn })
	if !ok {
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
		case now := <-ticker.C:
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

// failingReader keeps the error of a read, apart from the end.
type failingReader struct {
	io.Reader
	err error
}

func (r *failingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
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
