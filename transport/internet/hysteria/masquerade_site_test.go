package hysteria

import (
	"context"
	gotls "crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// dialMasquerade returns a stranger's HTTP/3 connection to a server that
// masquerades as the site at url.
func dialMasquerade(t *testing.T, url string) *http3.ClientConn {
	t.Helper()
	return (&http3.Transport{DisableCompression: true}).NewClientConn(dialMasqueradeQUIC(t, url))
}

func dialMasqueradeQUIC(t *testing.T, url string) *quic.Conn {
	t.Helper()
	settings := hysteriaTestSettings(t)
	settings.ProtocolSettings = &Config{Auth: "test", MasqType: "proxy", MasqUrl: url, MasqUrlInsecure: true}
	port := reserveHysteriaUDPPort(t)
	listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), settings, func(context.Context, stat.Connection) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tlsConfig := &gotls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true, // #nosec G402 -- generated test certificate
		NextProtos:         []string{"h3"},
	}
	conn, err := quic.DialAddr(ctx, fmt.Sprintf("127.0.0.1:%d", port), tlsConfig, &quic.Config{InitialStreamReceiveWindow: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	return conn
}

// openRequest sends the header of a request and leaves its stream open.
func openRequest(t *testing.T, conn *http3.ClientConn, r *http.Request) *http3.RequestStream {
	t.Helper()
	stream, err := conn.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	if err := stream.SendRequestHeader(r); err != nil {
		t.Fatal(err)
	}
	return stream
}

// receive takes what comes on ch, within the time a test may wait.
func receive[T any](t *testing.T, ch <-chan T) (v T) {
	t.Helper()
	select {
	case v = <-ch:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing came for 10 seconds")
	}
	return v
}

// The site is asked for what the visitor asked for: Go's client would ask for
// gzip on its own and unpack the answer, which then has no length, and
// ReverseProxy sorts a query and leaves out what Go cannot parse.
func TestMasqueradeProxyAsksWhatTheVisitorAsked(t *testing.T) {
	asked := make(chan *http.Request, 1)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r
		w.Header().Set("Content-Length", "4")
		io.WriteString(w, "page")
	}))
	defer site.Close()
	for url, uri := range map[string]string{
		site.URL:              "/dir?b=1;a=2&c=%zz&a=3",
		site.URL + "?lang=en": "/dir?lang=en&b=1;a=2&c=%zz&a=3",
	} {
		conn := dialMasquerade(t, url)
		for _, encoding := range []string{"", "br"} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost/dir?b=1;a=2&c=%zz&a=3", nil)
			if encoding != "" {
				r.Header.Set("Accept-Encoding", encoding)
			}
			rsp, err := conn.RoundTrip(r)
			if err != nil {
				t.Fatal(err)
			}
			rsp.Body.Close()
			got := receive(t, asked)
			if got.RequestURI != uri || got.Header.Get("Accept-Encoding") != encoding {
				t.Errorf("the site was asked for %q with the encoding %q, want %q and %q", got.RequestURI, got.Header.Get("Accept-Encoding"), uri, encoding)
			}
			if rsp.ContentLength != 4 {
				t.Errorf("the answer has the length %d", rsp.ContentLength)
			}
		}
	}
}

// Web servers answer a GET when they have its header. A site in Go reads a body
// it was told of first, and Go's client waits for one for 200 ms.
func TestMasqueradeProxyAnswersAGetBeforeItsStreamEnds(t *testing.T) {
	bodies := make(chan int64, 1)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodies <- r.ContentLength
		io.WriteString(w, "page")
	}))
	defer site.Close()
	conn := dialMasquerade(t, site.URL)
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, "MKCOL", "MOVE", "COPY"} {
		stream := openRequest(t, conn, httptest.NewRequestWithContext(t.Context(), method, "https://localhost/", nil))
		rsp, err := stream.ReadResponse()
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if length := receive(t, bodies); rsp.StatusCode != http.StatusOK || length != 0 {
			t.Errorf("%s got %d for a body of %d", method, rsp.StatusCode, length)
		}
		select {
		case <-stream.Context().Done(): // the server wants no more
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the stream stays open", method)
		}
		var stopped *quic.StreamError
		if err := context.Cause(stream.Context()); !errors.As(err, &stopped) || stopped.ErrorCode != quic.StreamErrorCode(http3.ErrCodeNoError) {
			t.Errorf("%s: the server ends the request with %v", method, err)
		}
	}
	// Another method has a body, whether it says how long it is or not.
	for announced, want := range map[int64]int64{4: 4, -1: -1} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "https://localhost/", strings.NewReader("body"))
		r.ContentLength = announced
		rsp, err := conn.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		rsp.Body.Close()
		if length := receive(t, bodies); length != want {
			t.Errorf("a body with the length %d has the length %d at the site", announced, length)
		}
	}
}

// The site has not failed when a visitor does not send what he announced.
func TestMasqueradeProxyResetsAMalformedUpload(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			panic(http.ErrAbortHandler)
		}
	}))
	defer site.Close()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://localhost/", strings.NewReader("part"))
	r.ContentLength = 5
	rsp, err := dialMasquerade(t, site.URL).RoundTrip(r)
	var reset *http3.Error
	if !errors.As(err, &reset) || !reset.Remote || reset.ErrorCode != http3.ErrCodeInternalError {
		t.Fatalf("got the answer %v and %v, want a reset", rsp, err)
	}
}

// Over HTTP/3 a site in Go, such as Caddy, has a page for "OPTIONS *". Over
// HTTP/1.1 net/http answers it instead of the site.
func TestMasqueradeProxyOptionsAsteriskOfAGoSite(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Caddy")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer site.Close()
	for _, body := range []string{"", "body"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "https://localhost/", strings.NewReader(body))
		r.URL.Path = "*"
		rsp, err := dialMasquerade(t, site.URL).RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		rsp.Body.Close()
		if rsp.StatusCode != http.StatusNotFound || rsp.Header.Get("Server") != "Caddy" {
			t.Errorf("got %d from %q, want 404 from Caddy", rsp.StatusCode, rsp.Header.Get("Server"))
		}
	}
}

// A site that answers "OPTIONS *" itself says what is allowed, and is not asked again.
func TestMasqueradeProxyOptionsAsteriskOfASiteThatAnswers(t *testing.T) {
	for _, allowed := range []string{"GET, OPTIONS", ""} {
		testOptionsAsteriskOfASiteThatAnswers(t, allowed)
	}
}

func testOptionsAsteriskOfASiteThatAnswers(t *testing.T, allowed string) {
	t.Helper()
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "*" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Allow", allowed)
	}))
	site.Config.DisableGeneralOptionsHandler = true
	site.Start()
	defer site.Close()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "https://localhost/", nil)
	r.URL.Path = "*"
	rsp, err := dialMasquerade(t, site.URL).RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	rsp.Body.Close()
	if got := rsp.Header["Allow"]; rsp.StatusCode != http.StatusOK || len(got) != 1 || got[0] != allowed {
		t.Errorf("got %d with Allow %q, want 200 with %q", rsp.StatusCode, got, allowed)
	}
}

// http.Dir("") is the directory Xray runs in, with its config.
func TestMasqueradeFileNeedsADirectory(t *testing.T) {
	if _, err := NewMasquerade(t.Context(), &Config{MasqType: "file"}); err == nil {
		t.Error("the working directory is the site")
	}
	if _, err := NewMasquerade(t.Context(), &Config{MasqType: "file", MasqFile: t.TempDir()}); err != nil {
		t.Error(err)
	}
}

// What a site says nothing about is not guessed: web servers pass such an
// answer on without a type.
func TestMasqueradeProxyGuessesNoType(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Content-Type"] = nil
		io.WriteString(w, "page")
	}))
	defer site.Close()
	rsp, err := dialMasquerade(t, site.URL).RoundTrip(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost/", nil))
	if err != nil {
		t.Fatal(err)
	}
	rsp.Body.Close()
	if kind, ok := rsp.Header["Content-Type"]; ok {
		t.Errorf("the answer has the type %q", kind)
	}
}

// startHTTP2Site starts a site that has no HTTP/1.1, for which net/http would fall back.
func startHTTP2Site(site *httptest.Server) {
	site.EnableHTTP2 = true
	site.Config.ErrorLog = log.New(io.Discard, "", 0)
	site.TLS = &gotls.Config{GetConfigForClient: func(hello *gotls.ClientHelloInfo) (*gotls.Config, error) {
		if slices.Contains(hello.SupportedProtos, "h2") {
			return nil, nil
		}
		return &gotls.Config{Certificates: site.TLS.Certificates, NextProtos: []string{"none"}}, nil
	}}
	site.StartTLS()
}

// Go's HTTP/2 client takes 4 MiB of an answer ahead of whoever reads it, for
// each of the thousand streams a visitor may open, and Linux as much over HTTP/1.1.
func TestMasqueradeProxyTakesLittleAheadOfAVisitor(t *testing.T) {
	for version, start := range map[int]func(*httptest.Server){1: (*httptest.Server).StartTLS, 2: startHTTP2Site} {
		const page = 8 << 20
		written := make(chan int, 1)
		site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != version {
				t.Errorf("the site is asked over %s", r.Proto)
			}
			control := http.NewResponseController(w)
			n := 0
			for block := make([]byte, 16<<10); n < page; n += len(block) {
				control.SetWriteDeadline(time.Now().Add(time.Second)) // nothing is taken any more
				if _, err := w.Write(block); err != nil {
					break
				}
				if err := control.Flush(); err != nil {
					break
				}
			}
			written <- n
		}))
		site.Config.ConnState = func(conn net.Conn, state http.ConnState) {
			if state == http.StateNew { // what waits at the site is not counted
				conn.(*gotls.Conn).NetConn().(*net.TCPConn).SetWriteBuffer(16 << 10)
			}
		}
		start(site)
		defer site.Close()
		stream := openRequest(t, dialMasquerade(t, site.URL), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost/", nil))
		if _, err := stream.ReadResponse(); err != nil {
			t.Fatal(err)
		}
		// The window of the visitor takes 64 KiB.
		select {
		case n := <-written:
			if n < 64<<10 || n > 320<<10*2/version { // Linux doubles what it is told
				t.Errorf("%d KiB of the answer were taken over HTTP/%d for a visitor who does not read", n>>10, version)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the site still writes")
		}
	}
}

// A site that hangs up on a request, as nginx does for "return 444" and Caddy for
// "abort", has not said 502.
func TestMasqueradeProxyHangsUpAsTheSite(t *testing.T) {
	for _, overHTTP2 := range []bool{false, true} {
		site := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
		if overHTTP2 {
			startHTTP2Site(site)
		} else {
			site.Start()
		}
		defer site.Close()
		conn := dialMasquerade(t, site.URL)
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			rsp, err := conn.RoundTrip(httptest.NewRequestWithContext(t.Context(), method, "https://localhost/", nil))
			var reset *http3.Error
			if !errors.As(err, &reset) || !reset.Remote || reset.ErrorCode != http3.ErrCodeGeneralProtocolError {
				t.Errorf("%s: got %v and %v, want a reset", method, rsp, err)
			}
		}
	}
}

// Go writes some characters of a path in another way than the visitor did, which
// a redirect of the site shows.
func TestMasqueradeProxyAsksForThePathAsItIs(t *testing.T) {
	asked := make(chan string, 1)
	site := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { asked <- r.RequestURI }))
	defer site.Close()
	for base, conn := range map[string]*http3.ClientConn{"": dialMasquerade(t, site.URL), "/base": dialMasquerade(t, site.URL+"/base/")} {
		for _, target := range []string{`/a|b"^{}?c=|`, "/%7Ea/%2f~", "//a|b", "/a#b", "/", "/?"} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost/", nil)
			r.URL.Opaque = target // as it is
			if strings.HasPrefix(target, "//") {
				r.URL.Opaque, r.URL.Path = "", "//a%7Cb" // Go has no way to ask for it
				target = "//a%257Cb"
			}
			rsp, err := conn.RoundTrip(r)
			if err != nil {
				t.Fatal(err)
			}
			rsp.Body.Close()
			if got := receive(t, asked); got != base+target {
				t.Errorf("the site was asked for %q instead of %q", got, base+target)
			}
		}
	}
}

// A site over TLS is asked over HTTP/1.1, which tells the order of its header. Over
// HTTP/2 the requests of all visitors would also be on one connection, which nginx ends
// for a header above its limit of 16 KB.
func TestMasqueradeProxyAsksASiteOverTLSWithHTTP1(t *testing.T) {
	asked := make(chan [2]string, 4)
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { asked <- [2]string{r.Proto, r.RemoteAddr} }))
	site.EnableHTTP2 = true
	site.TLS = &gotls.Config{NextProtos: []string{"h2", "http/1.1"}} // as nginx; httptest names h2 only
	site.StartTLS()
	defer site.Close()
	conn := dialMasquerade(t, site.URL)
	long := strings.Repeat("a", 16<<10)
	for _, tt := range []struct{ path, name, value, proto string }{
		{"/", "X-A", "1", "HTTP/1.1"},
		{"/", "X-A", long, "HTTP/1.1"},
		{"/", "X-" + long, "1", "HTTP/1.1"},
		{"/" + long, "X-A", "1", "HTTP/1.1"},
		{"/", "X-A", long[:9<<10], "HTTP/2.0"}, // over HTTP/1.1 nginx takes 8 KB
		{"/" + long[:9<<10], "X-A", "1", "HTTP/2.0"},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost"+tt.path, nil)
		r.Header.Set(tt.name, tt.value)
		rsp, err := conn.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		rsp.Body.Close()
		if got := receive(t, asked); got[0] != tt.proto {
			t.Errorf("the site was asked over %s for %d bytes, want %s", got[0], len(tt.path)+len(tt.name)+len(tt.value), tt.proto)
		}
	}
}

// What Go's client or a site in Go refuses in a request, and web servers over HTTP/3
// do not, is not asked of the site: the visitor would get an error of Go.
func TestMasqueradeProxyAsksNothingGoRefuses(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Uri", r.RequestURI)
		w.Header().Set("Expected", r.Header.Get("Expect"))
	}))
	defer site.Close()
	conn := dialMasquerade(t, site.URL)
	for _, tt := range []struct{ method, target, name, value, uri string }{
		{http.MethodPost, "/", "Trailer", "Content-Length", "/"},
		{http.MethodPost, "/", "Trailer", "Transfer-Encoding, X-Sum", "/"},
		{http.MethodGet, "/", "Expect", "foo", "/"},
		{http.MethodGet, "/a b|", "X-A", "1", "/a%20b%7C"},
	} {
		var body io.Reader
		if tt.method == http.MethodPost {
			body = io.MultiReader(strings.NewReader("body")) // of a length that is not known
		}
		r := httptest.NewRequestWithContext(t.Context(), tt.method, "https://localhost/", body)
		r.URL.Opaque = tt.target
		r.Header.Set(tt.name, tt.value)
		rsp, err := conn.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		rsp.Body.Close()
		if rsp.StatusCode != http.StatusOK || rsp.Header.Get("Uri") != tt.uri || rsp.Header.Get("Expected") != "" {
			t.Errorf("%v: got %d and %v", tt, rsp.StatusCode, rsp.Header)
		}
	}
}
