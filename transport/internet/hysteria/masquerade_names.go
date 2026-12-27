package hysteria

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"

	"github.com/xtls/xray-core/transport/internet/stall"
	"golang.org/x/net/http/httpguts"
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
type siteTransport struct {
	*http.Transport
}

func (t siteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	malformed := func(name string, _ []string) bool { return !httpguts.ValidHeaderFieldName(name) }
	r = r.WithContext(untracedContext{r.Context()})
	if r.Body != nil && r.Body != http.NoBody && r.GetBody == nil {
		body := &visitorBody{ReadCloser: r.Body}
		r.Body, r.GetBody = body, body.again
	}
	rsp, err := t.Transport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if rsp.ContentLength < 0 {
		stall.LengthUnknown(r.Context())
	}
	maps.DeleteFunc(rsp.Header, malformed)
	maps.DeleteFunc(rsp.Trailer, malformed) // so far the announced names
	if rsp.StatusCode != http.StatusSwitchingProtocols {
		rsp.Body = &trailedBody{ReadCloser: rsp.Body, ended: func() { maps.DeleteFunc(rsp.Trailer, malformed) }}
	}
	return rsp, nil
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
	some  bool        // something was read
	begun atomic.Bool // a Read was called
	empty atomic.Bool // it has ended without anything in it
}

func (b *visitorBody) Read(p []byte) (int, error) {
	b.begun.Store(true)
	n, err := b.ReadCloser.Read(p)
	b.some = b.some || n > 0
	if err == io.EOF {
		b.empty.Store(!b.some)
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
	return nil, errors.New("the body cannot be sent again")
}
