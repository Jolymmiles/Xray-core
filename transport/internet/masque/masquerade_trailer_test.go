package masque

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// The site's trailers reach the visitor over every HTTP version, as the proxy
// itself passes them.
func TestMasqueradePassesTrailers(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/announced":
			w.Header().Set("Trailer", "X-Sum, X-Unset")
			io.WriteString(w, "body")
			w.Header().Set("X-Sum", "1")
		case "/unannounced":
			io.WriteString(w, "body")
			w.(http.Flusher).Flush()
			w.Header().Set(http.TrailerPrefix+"X-Sum", "1")
		case "/empty":
			w.Header().Set("Trailer", "X-Sum")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			w.Header().Set("X-Sum", "1")
		case "/none":
			io.WriteString(w, "body")
		}
	}))
	t.Cleanup(site.Close)
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL})

	h1 := &http.Transport{TLSClientConfig: clientTLS("http/1.1")}
	h2 := &http2.Transport{TLSClientConfig: clientTLS("h2")}
	h3 := &http3.Transport{TLSClientConfig: clientTLS("h3")}
	t.Cleanup(func() { h1.CloseIdleConnections(); h2.CloseIdleConnections(); h3.Close() })
	for _, v := range []struct {
		name string
		rt   http.RoundTripper
	}{{"h1", h1}, {"h2", h2}, {"h3", h3}} {
		for path, want := range map[string]string{"/announced": "1", "/unannounced": "1", "/empty": "1", "/none": ""} {
			t.Run(v.name+path, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+path, nil)
				require.NoError(t, err)
				req.Header.Set("TE", "trailers")
				rsp, err := v.rt.RoundTrip(req)
				require.NoError(t, err)
				defer rsp.Body.Close()
				body, err := io.ReadAll(rsp.Body)
				require.NoError(t, err)
				if path == "/empty" {
					require.Empty(t, body)
				} else {
					require.Equal(t, "body", string(body))
				}
				require.Empty(t, rsp.Header.Get("X-Sum"), "sent as a header")
				require.Equal(t, want, rsp.Trailer.Get("X-Sum"))
			})
		}
	}
}

// Go's client accepts a space in the names of a site's headers and trailers. No
// HTTP/2 or HTTP/3 client does: the field is left out, or it costs the page.
func TestMasqueradeLeavesOutMalformedNames(t *testing.T) {
	const answer = "HTTP/1.1 200 OK\r\nX-Kept: b\r\nTransfer-Encoding: chunked\r\n"
	const body = "\r\n4\r\nbody\r\n0\r\n"
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", UrlXForwarded: true, Url: rawSite(t, map[string]string{
		"header":  answer + "Bad Name: a\r\n" + body + "\r\n",
		"hints":   "HTTP/1.1 103 Early Hints\r\nBad Name: a\r\nLink: </a>\r\n\r\n" + answer + body + "\r\n",
		"trailer": answer + body + "Bad Name: a\r\n\r\n",
		// ReverseProxy compares the number of trailers with the number announced.
		"announced": answer + "Trailer: Bad Name\r\n" + body + "Bad Name: a\r\nX-Sum: 1\r\n\r\n",
		"both":      answer + "Bad Name: a\r\n" + body + "Bad Name: a\r\nX-Sum: 1\r\n\r\n",
	}) + "?"})
	h1 := &http.Transport{TLSClientConfig: clientTLS("http/1.1")}
	h2 := &http2.Transport{TLSClientConfig: clientTLS("h2")}
	h3 := &http3.Transport{TLSClientConfig: clientTLS("h3")}
	t.Cleanup(func() { h1.CloseIdleConnections(); h2.CloseIdleConnections(); h3.Close() })
	for name, rt := range map[string]http.RoundTripper{"h1": h1, "h2": h2, "h3": h3} {
		for path, sum := range map[string]string{"/header": "", "/hints": "", "/trailer": "", "/announced": "1", "/both": "1"} {
			t.Run(name+path, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+path, nil)
				require.NoError(t, err)
				rsp, err := rt.RoundTrip(req)
				require.NoError(t, err)
				defer rsp.Body.Close()
				body, err := io.ReadAll(rsp.Body)
				require.NoError(t, err)
				require.Equal(t, "body", string(body))
				require.Equal(t, "b", rsp.Header.Get("X-Kept"))
				require.Equal(t, sum, rsp.Trailer.Get("X-Sum"))
				require.NotContains(t, rsp.Header, "Bad Name")
				require.NotContains(t, rsp.Trailer, "Bad Name")
			})
		}
	}
}
