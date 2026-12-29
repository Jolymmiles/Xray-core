package hysteria

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/transport/internet/stall"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
)

// siteTransport carries the requests of visitors to the site.
//
//   - It leaves out the headers and trailers whose names Go's client accepts with
//     a space in them, as net/http's own server does. Over HTTP/2 and HTTP/3 such
//     a name makes the whole answer malformed.
//   - It keeps preliminary answers (100, 103) from ReverseProxy. nginx passes on
//     neither over HTTP/2 and HTTP/3, a 103 not unless early_hints is on. ReverseProxy would write them to the visitor from the
//     loop that reads the site's HTTP/2 connection: one visitor who does not take
//     his would hold up all others.
//   - It lets a request whose body turned out to be empty be sent again when the
//     site has hung up on it. HTTP/3 does not say beforehand that there is none.
//   - It leaves out the body of a GET and the like that has not said how long it is,
//     unless it came in chunks over HTTP/1.1, where one without a body says so.
//     Go would wait 200 ms for one, and a site in Go then reads it before it
//     answers, while web servers answer such a request when they have its header.
//   - It tells in which order the header has come. Go does not do so over HTTP/2, so a
//     site over TLS is asked over HTTP/1.1 for it, unless it has HTTP/2 only or the request
//     a long line, which nginx takes over HTTP/2 only.
//   - It sends a request with a header longer than that over a connection of its own.
//   - It asks for a page if net/http answered "OPTIONS *" in place of a site that
//     would get it over HTTP/3.
type siteTransport struct {
	*http.Transport
	own       *http.Transport // over HTTP/1.1 to a site that may be asked over HTTP/2, or nil
	onlyHTTP2 *recently       // the site has refused HTTP/1.1, or nil without own
}

func (t siteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	malformed := func(name string, _ []string) bool { return !httpguts.ValidHeaderFieldName(name) }
	r = r.WithContext(untracedContext{r.Context()})
	var site atomic.Pointer[headRecorder]
	order, _ := r.Context().Value(answerOrderKey{}).(*AnswerOrder)
	if order != nil {
		r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			conn, _ := info.Conn.(*headRecorder)
			if conn != nil {
				conn.start()
			}
			site.Store(conn)
		}}))
	}
	if r.ContentLength <= 0 && len(r.TransferEncoding) == 0 {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions, "MKCOL", "MOVE", "COPY":
			r.Body, r.ContentLength = nil, 0
		}
	}
	if !strings.EqualFold(r.Header.Get("Expect"), "100-continue") {
		r.Header.Del("Expect") // Go answers any other with a 417, over HTTP/1.1 only
	}
	maps.DeleteFunc(r.Trailer, func(name string, _ []string) bool { return !httpguts.ValidTrailerHeader(name) }) // Go sends no request with these
	var body *visitorBody
	if r.Body != nil && r.Body != http.NoBody && r.GetBody == nil {
		body = &visitorBody{ReadCloser: r.Body}
		r.Body, r.GetBody = body, body.again
	}
	transport := t.Transport
	if t.own != nil && !t.onlyHTTP2.is() && overHTTP1(r, order != nil) {
		transport = t.own
	}
	rsp, err := transport.RoundTrip(r)
	if err != nil && transport != t.Transport && (errors.Is(err, ErrHTTP2Only) || refusesHTTP1(err)) { // nothing was sent
		t.onlyHTTP2.found()
		transport = t.Transport
		rsp, err = transport.RoundTrip(r)
	}
	if err != nil {
		if body != nil && body.failed.Load() {
			if body.malformed.Load() {
				return nil, errMalformedBody
			}
			return nil, fmt.Errorf("%w: %w", errVisitorBody, err)
		}
		return nil, err
	}
	_, http3Visitor := r.Context().Value(http3.ServerContextKey).(*http3.Server)
	if http3Visitor && answeredByGo(r, rsp) {
		rsp.Body.Close()
		r = r.Clone(r.Context())
		r.URL.Path = "/*"
		r.Body, r.GetBody, r.ContentLength = nil, nil, 0 // it has been read
		if rsp, err = transport.RoundTrip(r); err != nil {
			return nil, err
		}
	}
	if conn := site.Load(); conn != nil {
		order.names = conn.names()
	}
	if caddy, _ := IsCaddy(rsp.Header); caddy {
		if http3Visitor {
			// Caddy announces HTTP/3 to the others only. It may be known by nothing else.
			if order != nil {
				order.hidesHTTP3 = true
			} else {
				rsp.Header.Del("Alt-Svc")
			}
			_, named := rsp.Header["Content-Length"]
			if !named && (r.Method == http.MethodHead || !bodyAllowed(rsp.StatusCode)) {
				rsp.Header.Set("Content-Length", "0") // as its quic-go does for an answer without a body
			}
		}
	} else if rsp.ContentLength < 0 {
		stall.LengthUnknown(r.Context())
	}
	if rsp.StatusCode == http.StatusNotModified {
		rsp.Body.Close()
		rsp.Body = http.NoBody // Go waits over HTTP/2 for as much as Content-Length says
	}
	maps.DeleteFunc(rsp.Header, malformed)
	maps.DeleteFunc(rsp.Trailer, malformed) // so far the announced names
	if rsp.StatusCode != http.StatusSwitchingProtocols {
		rsp.Body = &trailedBody{ReadCloser: rsp.Body, ended: func() { maps.DeleteFunc(rsp.Trailer, malformed) }}
	}
	return rsp, nil
}

// errSiteHungUp says that the site has closed a connection that it had left open
// before, and that the request cannot be sent again.
var errSiteHungUp = errors.New("the site hung up, and the body cannot be sent again")

// headerSize returns the length of the longest line in the header of r, and of all.
func headerSize(r *http.Request) (longest, total int) {
	longest = len(r.Method) + len(r.URL.RequestURI()) + len("  HTTP/1.1")
	total = longest
	for name, values := range r.Header {
		for _, value := range values {
			longest = max(longest, len(name)+len(value)+len(": "))
			total += len(name) + len(value) + 32
		}
	}
	return longest, total
}

// overHTTP1 reports whether a site that speaks both is asked over HTTP/1.1: if the
// order of its header is wanted, unless nginx would refuse a line over 8 KB there, or
// if r may break the limits it has by default over HTTP/2, 16 KB for a field and 32 KB
// in all. It then closes the connection, on which the requests of all visitors are.
func overHTTP1(r *http.Request, ordered bool) bool {
	longest, total := headerSize(r)
	return longest > 15<<10 || total > 28<<10 || ordered && longest < 8<<10-2
}

// errVisitorBody says that a request failed because of what the visitor sent.
var errVisitorBody = errors.New("the body of the request failed")

// errMalformedBody says that the visitor is there, but his body cannot be understood.
var errMalformedBody = errors.New("the body of the request is malformed")

// hungUp reports whether the site has closed the connection, or reset the stream,
// instead of an answer. If it is not there, or says what is none, it has not.
func hungUp(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, errSiteHungUp) {
		return true
	}
	if op, ok := errors.AsType[*net.OpError](err); ok {
		return op.Op == "read" || op.Op == "write"
	}
	_, ok := errors.AsType[http2.StreamError](err)
	return ok
}

// keepPath asks the site for the path as the visitor has written it. url.URL
// writes some characters in another way.
func keepPath(pr *httputil.ProxyRequest, site *url.URL, proxy func(*http.Request) (*url.URL, error)) {
	path, _, _ := strings.Cut(pr.In.RequestURI, "?")
	path = strings.TrimSuffix(site.EscapedPath(), "/") + path
	if path == pr.Out.URL.EscapedPath() || strings.Contains(path, " ") || !strings.HasPrefix(pr.In.RequestURI, "/") || strings.HasPrefix(path, "//") {
		return
	}
	if proxy != nil {
		if via, err := proxy(pr.Out); via != nil || err != nil {
			return // which needs the whole URL
		}
	}
	pr.Out.URL.Opaque = path
}

// answeredByGo reports whether net/http itself answered an "OPTIONS *", which it does
// without saying what is allowed.
func answeredByGo(r *http.Request, rsp *http.Response) bool {
	_, allows := rsp.Header["Allow"]
	return r.Method == http.MethodOptions && r.URL.Path == "*" && !allows &&
		rsp.StatusCode == http.StatusOK && rsp.ContentLength == 0 && rsp.Header.Get("Server") == ""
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

// untracedContext hides the httptrace of ReverseProxy, which looks for
// preliminary answers only.
type untracedContext struct {
	context.Context
}

func (c untracedContext) Value(key any) any {
	value := c.Context.Value(key)
	if _, ok := value.(*httptrace.ClientTrace); ok {
		return nil
	}
	return value
}

// visitorBody is the body of a request, which may turn out to be empty.
type visitorBody struct {
	io.ReadCloser
	some   bool        // something was read
	begun  atomic.Bool // a Read was called
	empty  atomic.Bool // it has ended without anything in it
	failed atomic.Bool // it has not come as announced
	// malformed is set beside failed if what came is not what a body in chunks is
	malformed atomic.Bool
}

func (b *visitorBody) Read(p []byte) (int, error) {
	b.begun.Store(true)
	n, err := b.ReadCloser.Read(p)
	b.some = b.some || n > 0
	if err == io.EOF {
		b.empty.Store(!b.some)
	} else if err != nil {
		_, broken := errors.AsType[net.Error](err)
		if !broken && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, http.ErrBodyReadAfterClose) {
			b.malformed.Store(true)
		}
		b.failed.Store(true)
	}
	return n, err
}

// Close leaves a body that was not read to the server, for the request to be sent
// again with it. The server closes it when the answer has ended.
func (b *visitorBody) Close() error {
	if !b.begun.Load() {
		return nil
	}
	return b.ReadCloser.Close()
}

func (b *visitorBody) again() (io.ReadCloser, error) {
	switch {
	case !b.begun.Load():
		return b, nil
	case b.empty.Load():
		return http.NoBody, nil
	}
	return nil, errSiteHungUp
}
