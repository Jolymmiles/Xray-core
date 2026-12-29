package hysteria

import (
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
)

// ConnectProxy returns what answers the CONNECT of a stranger with the refusal of
// the site that proxy asks. ReverseProxy refuses the method itself, with a 502 that
// no site has.
func ConnectProxy(proxy *httputil.ReverseProxy) http.Handler {
	connect := &httputil.ReverseProxy{
		Rewrite:        proxy.Rewrite,
		Transport:      connectTransport{proxy.Transport},
		BufferPool:     proxy.BufferPool,
		ErrorLog:       proxy.ErrorLog,
		ModifyResponse: proxy.ModifyResponse,
		ErrorHandler:   proxy.ErrorHandler,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor >= 2 { // where nginx knows no CONNECT
			fields := []HeaderField{{":authority", r.Host}, {"user-agent", r.UserAgent()}}
			if served, _ := ServeRefusal(r.Context(), w, fields, r.ProtoMajor, r.RemoteAddr, r.TLS, proxy); served {
				return
			}
		}
		r = r.Clone(r.Context())
		// What belongs to a tunnel stays here, a mistyped password above all.
		r.Header = http.Header{"User-Agent": r.Header["User-Agent"]}
		r.Body = http.NoBody
		r.ContentLength = 0
		r.Method = http.MethodGet // connectTransport puts it back
		if r.URL.Path == "" {
			r.URL = &url.URL{Path: "/"}
		}
		connect.ServeHTTP(w, r)
	})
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
	rsp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return rsp, nil
}
