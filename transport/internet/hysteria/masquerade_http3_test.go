package hysteria

import (
	"bufio"
	"bytes"
	"context"
	gotls "crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/quic-go/qpack"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet/stall"
)

// http3 keeps a stream, with all that has come on it, until both of its halves have
// ended by its own hand. Then the connection is idle, which it ends here at once.
func TestOrderedAnswerLeavesNothingOpen(t *testing.T) {
	request := string(appendHeadersFrame(nil, []qpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: "localhost"}, {Name: ":path", Value: "/"}}))
	for name, tt := range map[string]struct {
		body string // that nobody reads
		site http.HandlerFunc
	}{
		"end after the answer": {"", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "page") }},
		"unread body":          {"\x00\x44\x00" + strings.Repeat("a", 0x400), func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "page") }},
		"site breaks off": {"", func(w http.ResponseWriter, _ *http.Request) {
			http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			var requests RequestStreams
			server := &http3.Server{
				IdleTimeout: 50 * time.Millisecond,
				Handler: requests.Order(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Server", "nginx")
					tt.site(w, r)
				})),
				StreamDispatcher: func(_ http3.FrameType, stream *quic.Stream, _ error) (bool, error) {
					requests.Add(stream)
					return false, nil
				},
			}
			certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
			pair, err := gotls.X509KeyPair(certificate.ToPEM())
			if err != nil {
				t.Fatal(err)
			}
			listener, err := quic.ListenAddr("127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h3"}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				if conn, err := listener.Accept(t.Context()); err == nil {
					server.ServeQUICConn(conn)
				}
			}()
			conn, err := quic.DialAddr(t.Context(), listener.Addr().String(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{KeepAlivePeriod: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "")
			stream, err := conn.OpenStreamSync(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			stream.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(stream, request+tt.body)
			io.Copy(io.Discard, stream) // the answer, or a reset
			stream.Close()
			select {
			case <-conn.Context().Done():
			case <-time.After(5 * time.Second):
				t.Error("the request is still there")
			}
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
				left := 0
				requests.streams.Range(func(any, any) bool { left++; return true })
				if left == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%d streams are kept", left)
				}
			}
		})
	}
}

// Whoever has taken a stream has to end it, also when it turns out not to be known
// or the visitor has left.
func TestOrderedAnswerWithoutAStreamIsAnEnd(t *testing.T) {
	var requests RequestStreams
	recorder := &takenAnswer{ResponseWriter: httptest.NewRecorder()}
	func() {
		defer func() { recover() }()
		requests.Order(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Server", "nginx")
			io.WriteString(w, "page")
		})).ServeHTTP(recorder, &http.Request{ProtoMajor: 3})
	}()
	if recorder.taken {
		t.Error("the stream was taken for nothing")
	}
}

// takenAnswer notes that its stream was asked for.
type takenAnswer struct {
	http.ResponseWriter
	taken bool
}

func (w *takenAnswer) HTTPStream() (*http3.Stream, error) {
	w.taken = true
	return nil, errors.New("no stream")
}

// A site may answer while the upload still goes on.
func TestMasqueradeAnswersDuringAnUpload(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex()
		io.ReadFull(r.Body, make([]byte, 1))
		w.Header().Set("Server", "nginx")
		http.NewResponseController(w).Flush()
		io.Copy(w, r.Body)
	}))
	defer site.Close()
	stream := openRequest(t, dialMasquerade(t, site.URL), httptest.NewRequest("REPORT", "https://localhost/", nil))
	io.WriteString(stream, "a")
	rsp, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(stream, "b")
	stream.Close()
	if body, err := io.ReadAll(rsp.Body); err != nil || string(body) != "b" {
		t.Errorf("got %q and %v", body, err)
	}
}

// What a site over TLS says of itself counts as well: the order of its header, and
// that it is Caddy, if only its Alt-Svc tells.
func TestMasqueradeOfASiteOverTLS(t *testing.T) {
	head := "Date: Mon, 28 Dec 2026 00:00:00 GMT\r\nContent-Type: text/html\r\nContent-Length: 4\r\nConnection: keep-alive\r\nEtag: \"1\"\r\nX-B: 1\r\nX-A: 1\r\nAccept-Ranges: bytes\r\n"
	answer := func(named string) func(r *http.Request) []string {
		return func(r *http.Request) []string {
			if r.URL.Path == "/abort" {
				return nil
			}
			return []string{"HTTP/1.1 200 OK\r\n" + named + head + "\r\npage"}
		}
	}
	conn := dialMasqueradeQUIC(t, "https"+strings.TrimPrefix(writtenSiteTLS(t, answer("Server: nginx\r\n")), "http"))
	var names []string
	got := askRaw(t, conn, true, get("/")...)
	for _, f := range got.header {
		names = append(names, f.Name)
	}
	if want := []string{":status", "server", "date", "content-type", "content-length", "etag", "x-b", "x-a", "accept-ranges"}; !slices.Equal(names, want) || got.body != "page" {
		t.Errorf("got %v, %q and %v", names, got.body, got.err)
	}
	conn = dialMasqueradeQUIC(t, "https"+strings.TrimPrefix(writtenSiteTLS(t, answer("Alt-Svc: h3=\":443\"; ma=2592000\r\n")), "http"))
	for _, path := range []string{"/", "/abort"} {
		got = askRaw(t, conn, true, get(path)...)
	}
	var reset *quic.StreamError
	if !errors.As(got.err, &reset) || reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeInternalError) {
		t.Errorf("Caddy hung up: %v and %v", got.header, got.err)
	}
}

// Such a site may also speak HTTP/2 only.
func TestMasqueradeOfAnHTTP2Site(t *testing.T) {
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
	startHTTP2Site(site)
	defer site.Close()
	client := dialMasquerade(t, site.URL)
	for range 2 {
		stream := openRequest(t, client, httptest.NewRequest("REPORT", "https://localhost/", nil))
		io.WriteString(stream, "body")
		stream.Close()
		rsp, err := stream.ReadResponse()
		if err != nil {
			t.Fatal(err)
		}
		if body, err := io.ReadAll(rsp.Body); err != nil || string(body) != "body" || rsp.StatusCode != http.StatusOK {
			t.Errorf("got %d, %q and %v", rsp.StatusCode, body, err)
		}
	}
}

// A request that only its connection headers keep from http3 ends as any other.
func TestMasqueradeHangsUpWithoutConnectionFields(t *testing.T) {
	conn := dialMasqueradeQUIC(t, writtenSite(t, func(r *http.Request) []string {
		if r.URL.Path == "/abort" {
			return nil
		}
		return []string{"HTTP/1.1 404 Not Found\r\nServer: nginx/1.26.3\r\nContent-Length: 0\r\n\r\n"}
	}))
	for _, more := range [][]string{nil, {"connection", "close"}} {
		got := askRaw(t, conn, true, get("/abort", more...)...)
		var reset *quic.StreamError
		if !errors.As(got.err, &reset) || reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeGeneralProtocolError) {
			t.Errorf("%v: got %v and %v", more, got.header, got.err)
		}
	}
}

// A visitor who pauses lets the deadline of a write pass in the middle of a DATA frame,
// and gets the rest of it when he goes on.
func TestOrderedAnswerGoesOnAfterAPause(t *testing.T) {
	page := make([]byte, 1<<20)
	for i := range page {
		page[i] = byte(i * 7 >> 3)
	}
	site := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		w.Write(page[:300000])
		w.Write(page[300000:])
	})
	visitMasquerade(t, site, 64<<10, func(t *testing.T, _ *quic.Conn, client *http3.ClientConn) {
		rsp, err := openMasqueradeRequest(t, client, http.MethodGet, "").ReadResponse()
		if err != nil {
			t.Fatal(err)
		}
		var got []byte
		for part := make([]byte, 200000); err == nil; {
			var n int
			n, err = io.ReadFull(rsp.Body, part)
			got = append(got, part[:n]...)
			time.Sleep(2*stall.Step + time.Second)
		}
		if !bytes.Equal(got, page) {
			t.Errorf("got %d bytes that are not the page, and %v", len(got), err)
		}
	})
}

// A site that turns out not to be nginx answers the request itself, whose header has
// nothing of the refusal, and is not kept at work on that.
func TestRefusalLeavesNothingBehind(t *testing.T) {
	left := make(chan struct{})
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		context.AfterFunc(r.Context(), func() { close(left) })
		w.Header().Set("X-Refusal", "1")
		w.WriteHeader(http.StatusNotFound)
	})
	w := httptest.NewRecorder()
	w.Header().Set("X-Before", "1")
	served, _ := ServeRefusal(context.Background(), w, []HeaderField{{":method", "GET"}}, 3, "", nil, site)
	if served || w.Header().Get("X-Refusal") != "" || w.Header().Get("X-Before") == "" || w.Header()["Content-Type"] != nil {
		t.Errorf("served %v, header %v", served, w.Header())
	}
	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Error("the site is still asked")
	}
}

// The site may be behind a proxy that itself is spoken to over TLS, by its own name.
func TestMasqueradeOfASiteBehindAProxyOverTLS(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil, cert.DNSNames("origin.test"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "origin.test:443" {
			t.Errorf("the proxy is asked for %s %s", r.Method, r.Host)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		site := gotls.Server(conn, &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"http/1.1"}})
		if _, err := http.ReadRequest(bufio.NewReader(site)); err == nil {
			io.WriteString(site, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\npage")
		}
	}))
	defer proxy.Close()
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	roots.AppendCertsFromPEM(certPEM)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	usual := http.DefaultTransport
	defer func() { http.DefaultTransport = usual }()
	transport := usual.(*http.Transport).Clone()
	transport.Proxy, transport.TLSClientConfig = http.ProxyURL(proxyURL), &gotls.Config{RootCAs: roots}
	http.DefaultTransport = transport
	masquerade, err := NewMasquerade(t.Context(), &Config{MasqType: "proxy", MasqUrl: "https://origin.test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, _ := WithAnswerOrder(t.Context())
	w := httptest.NewRecorder()
	masquerade.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", nil))
	if w.Code != http.StatusOK || w.Body.String() != "page" {
		t.Errorf("got %d and %q", w.Code, w.Body)
	}
}
