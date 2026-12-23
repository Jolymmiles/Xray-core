package masque

import (
	"context"
	gotls "crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/hysteria"
)

const http1IdleTimeout = 75 * time.Second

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
	connect := site
	proxy, proxied := site.(*httputil.ReverseProxy)
	if proxied {
		connect = &httputil.ReverseProxy{
			Rewrite:      proxy.Rewrite,
			Transport:    connectTransport{proxy.Transport},
			BufferPool:   proxy.BufferPool,
			ErrorHandler: proxy.ErrorHandler,
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !proxied {
			w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat)) // the HTTP/2 server adds none
		}
		r = r.Clone(r.Context())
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
	}), nil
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
func serveHTTP1(ctx context.Context, conn net.Conn, handler http.Handler) {
	state := connectionState(conn)
	l := &oneConnListener{conn: &notifyConn{Conn: conn, closed: make(chan struct{})}}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.TLS = state
			handler.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: http2HandshakeTimeout,
		IdleTimeout:       http1IdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	server.Serve(l)
	<-l.conn.closed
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
