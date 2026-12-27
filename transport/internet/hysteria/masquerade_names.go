package hysteria

import (
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/textproto"

	"golang.org/x/net/http/httpguts"
)

// siteTransport leaves out the headers and trailers whose names Go's client
// accepts with a space in them, as net/http's own server does. Over HTTP/2 and
// HTTP/3 such a name makes the whole answer malformed.
type siteTransport struct {
	*http.Transport
}

func (t siteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	malformed := func(name string, _ []string) bool { return !httpguts.ValidHeaderFieldName(name) }
	// Comes before the trace of ReverseProxy, which passes a 103 on.
	r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(_ int, header textproto.MIMEHeader) error {
			maps.DeleteFunc(header, malformed)
			return nil
		},
	}))
	rsp, err := t.Transport.RoundTrip(r)
	if err != nil {
		return nil, err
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
