package hysteria

import (
	"bufio"
	"bytes"
	"context"
	gotls "crypto/tls"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/quic-go/qpack"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

// wireAnswer is an answer over HTTP/3 as it came.
type wireAnswer struct {
	header   []HeaderField
	body     string
	trailers []HeaderField
	err      error // what ended the stream, or nil for its end
}

func (a wireAnswer) names() (names []string) {
	for _, f := range a.header {
		names = append(names, f.Name)
	}
	return names
}

func (a wireAnswer) get(name string) string {
	for _, f := range a.header {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

// askRaw sends fields as they are, which no HTTP client does. What follows them
// is left out of the stream.
func askRaw(t *testing.T, conn *quic.Conn, end bool, fields ...string) wireAnswer {
	t.Helper()
	return askRawAfter(t, conn, nil, end, fields...)
}

// askRawAfter is askRaw with other frames ahead of the request.
func askRawAfter(t *testing.T, conn *quic.Conn, frames []byte, end bool, fields ...string) (answer wireAnswer) {
	t.Helper()
	stream, err := conn.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	var request []qpack.HeaderField
	for i := 0; i < len(fields); i += 2 {
		request = append(request, qpack.HeaderField{Name: fields[i], Value: fields[i+1]})
	}
	if _, err := stream.Write(appendHeadersFrame(frames, request)); err != nil {
		t.Fatal(err)
	}
	if end {
		stream.Close()
	} else {
		defer stream.CancelWrite(0)
	}
	r := bufio.NewReader(stream)
	for {
		kind, err := quicvarint.Read(r)
		if err != nil {
			if err != io.EOF {
				answer.err = err
			}
			return answer
		}
		length, err := quicvarint.Read(r)
		if err != nil {
			t.Fatal(err)
		}
		frame := make([]byte, length)
		if _, err := io.ReadFull(r, frame); err != nil {
			answer.err = err
			return answer
		}
		switch kind {
		case frameTypeData:
			answer.body += string(frame)
		case frameTypeHeaders:
			var block []HeaderField
			for next := qpack.NewDecoder().Decode(frame); ; {
				f, err := next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				block = append(block, HeaderField{f.Name, f.Value})
			}
			if answer.header == nil {
				answer.header = block
			} else {
				answer.trailers = block
			}
		}
	}
}

func get(path string, more ...string) []string {
	return append([]string{":method", "GET", ":scheme", "https", ":authority", "localhost", ":path", path}, more...)
}

// writtenSite answers a request with what answer returns, piece by piece, or hangs
// up if that is nothing or there is an empty piece.
func writtenSite(t *testing.T, answer func(r *http.Request) []string) string {
	t.Helper()
	return writtenSiteBehind(t, func(conn net.Conn) net.Conn { return conn }, answer)
}

func writtenSiteTLS(t *testing.T, answer func(r *http.Request) []string) string {
	t.Helper()
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	pair, err := gotls.X509KeyPair(certificate.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	config := &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"}}
	return writtenSiteBehind(t, func(conn net.Conn) net.Conn { return gotls.Server(conn, config) }, answer)
}

func writtenSiteBehind(t *testing.T, layer func(net.Conn) net.Conn, answer func(r *http.Request) []string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var serving sync.WaitGroup
	t.Cleanup(func() {
		l.Close()
		cancel()
		serving.Wait()
	})
	serving.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			serving.Go(func() {
				defer conn.Close()
				defer context.AfterFunc(ctx, func() { conn.Close() })()
				conn := layer(conn)
				for br := bufio.NewReader(conn); ; {
					r, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					pieces := answer(r)
					if pieces == nil {
						return
					}
					for _, piece := range pieces {
						if _, err := io.WriteString(conn, piece); err != nil || piece == "" {
							return
						}
					}
				}
			})
		}
	})
	return "http://" + l.Addr().String()
}

// A header reaches a visitor over HTTP/3 as nginx has sent it. http3 has it in
// another order each time, which no nginx does.
func TestMasqueradeKeepsTheOrderOfTheSite(t *testing.T) {
	const head = "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: Sun, 27 Dec 2026 00:00:00 GMT\r\nContent-Type: text/html\r\n"
	const rest = "Last-Modified: Sun, 27 Dec 2026 00:00:00 GMT\r\nConnection: keep-alive\r\nSet-Cookie: a=1\r\nETag: \"1\"\r\nSet-Cookie: b=2\r\nAccept-Ranges: bytes\r\n"
	long := strings.Repeat("a", 3*maxHeldPage)
	url := writtenSite(t, func(r *http.Request) []string {
		switch r.URL.Path {
		case "/long":
			return []string{head + "Content-Length: 12288\r\n" + rest + "\r\n" + long}
		case "/hinted":
			return []string{"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n" + head[:40], head[40:] + "Content-Length: 4\r\n" + rest + "\r", "\npage"}
		case "/chunked":
			return []string{head + "Transfer-Encoding: chunked\r\nTrailer: X-Sum\r\n" + rest + "\r\n4\r\npage\r\n0\r\nX-Sum: 1\r\n\r\n"}
		}
		if r.Method == http.MethodHead {
			return []string{head + "Content-Length: 4\r\n" + rest + "\r\n"}
		}
		return []string{head + "Content-Length: 4\r\n" + rest + "\r\npage"}
	})
	conn := dialMasqueradeQUIC(t, url)
	named := []string{":status", "server", "date", "content-type", "content-length", "last-modified", "set-cookie", "etag", "set-cookie", "accept-ranges"}
	chunked := []string{":status", "server", "date", "content-type", "trailer", "last-modified", "set-cookie", "etag", "set-cookie", "accept-ranges"}
	for _, tt := range []struct {
		fields   []string
		names    []string
		body     string
		trailers []HeaderField
	}{
		{get("/"), named, "page", nil},
		{get("/hinted"), named, "page", nil},
		{get("/long"), named, long, nil},
		{get("/chunked"), chunked, "page", []HeaderField{{"x-sum", "1"}}},
		{append([]string{":method", "HEAD"}, get("/")[2:]...), named, "", nil},
	} {
		for _, end := range []bool{true, false} {
			got := askRaw(t, conn, end, tt.fields...)
			if got.err != nil || got.body != tt.body || !slices.Equal(got.trailers, tt.trailers) {
				t.Errorf("%v: got %d bytes, the trailers %v and %v", tt.fields, len(got.body), got.trailers, got.err)
			}
			if !slices.Equal(got.names(), tt.names) {
				t.Errorf("%v: got %v, want %v", tt.fields, got.names(), tt.names)
			}
		}
	}
	if got := askRaw(t, conn, true, get("/")...); len(got.header) != 10 || got.header[6].Value != "a=1" || got.header[8].Value != "b=2" {
		t.Errorf("the cookies have changed places: %v", got.header)
	}
}

func TestAnswerOrder(t *testing.T) {
	header := func(server string) http.Header {
		h := http.Header{"Date": {"d"}, "Content-Type": {"t"}, "Content-Length": {"1"}, "Etag": {"e"}, "Accept-Ranges": {"b"}, "Vary": {"v"}}
		if server != "" {
			h.Set("Server", server)
		}
		return h
	}
	byName := []string{"Accept-Ranges", "Content-Type", "Etag", "Vary"}
	added := func(names ...string) []string { return append(slices.Clone(byName), names...) }
	caddy := []string{"Accept-Ranges", "Content-Type", "Etag", "Server", "Vary", "Content-Length", "Date"}
	for _, tt := range []struct {
		name         string
		site         []string // over HTTP/1.1
		server       string
		http2, http3 []string
	}{
		{
			"nginx",
			[]string{"Server", "Date", "Content-Type", "Content-Length", "Connection", "Vary", "Etag", "Accept-Ranges"},
			"nginx",
			[]string{"Server", "Date", "Content-Type", "Content-Length", "Vary", "Etag", "Accept-Ranges"},
			[]string{"Server", "Date", "Content-Type", "Content-Length", "Vary", "Etag", "Accept-Ranges"},
		},
		{
			"nginx over HTTP/2", nil, "openresty/1.27.1.2",
			[]string{"Server", "Date", "Content-Type", "Content-Length", "Vary", "Accept-Ranges", "Etag"},
			[]string{"Server", "Date", "Content-Type", "Content-Length", "Vary", "Accept-Ranges", "Etag"},
		},
		{
			"nginx without a name",
			[]string{"Date", "Content-Type", "Content-Length", "Connection", "Vary", "Etag", "Accept-Ranges"},
			"",
			[]string{"Date", "Content-Type", "Content-Length", "Vary", "Etag", "Accept-Ranges"},
			[]string{"Date", "Content-Type", "Content-Length", "Vary", "Etag", "Accept-Ranges"},
		},
		{"Caddy", []string{"Accept-Ranges", "Content-Length", "Content-Type", "Etag", "Server", "Vary", "Date"}, "Caddy", caddy, nil},
		{"Caddy over HTTP/2", nil, "Caddy", caddy, nil},
		{"Caddy without a name", []string{"Accept-Ranges", "Content-Length", "Content-Type", "Etag", "Vary", "Date"}, "", added("Content-Length", "Date"), nil},
		{
			"Caddy before a site with a date",
			[]string{"Accept-Ranges", "Content-Length", "Content-Type", "Date", "Etag", "Server", "Vary"},
			"Caddy",
			[]string{"Accept-Ranges", "Content-Type", "Date", "Etag", "Server", "Vary", "Content-Length"},
			nil,
		},
		{
			"a type guessed by Go",
			[]string{"Accept-Ranges", "Etag", "Vary", "Date", "Content-Length", "Content-Type"},
			"",
			[]string{"Accept-Ranges", "Etag", "Vary", "Content-Type", "Content-Length", "Date"},
			nil,
		},
		{"no site", nil, "", added("Content-Length", "Date"), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for major, want := range map[int][]string{2: tt.http2, 3: tt.http3} {
				var got []string
				for _, f := range (&AnswerOrder{names: tt.site}).Fields(header(tt.server), major) {
					got = append(got, f.Name)
				}
				if !slices.Equal(got, want) {
					t.Errorf("HTTP/%d: got %v, want %v", major, got, want)
				}
			}
		})
	}
}

// refusingSite answers as nginx, or as Caddy, to "GET *" and to pages.
func refusingSite(t *testing.T, server string) string {
	return writtenSite(t, func(r *http.Request) []string {
		status, page := "200 OK", "page"
		if r.RequestURI == "*" {
			if status, page = "400 Bad Request", "<h1>400 Bad Request</h1>\r\n"; !strings.HasPrefix(server, "nginx") {
				status, page = "404 Not Found", "none"
			}
		}
		length := http.Header{"Content-Length": {strconv.Itoa(len(page))}}
		var head bytes.Buffer
		length.Write(&head)
		if r.Method == http.MethodHead {
			page = ""
		}
		return []string{"HTTP/1.1 " + status + "\r\nServer: " + server + "\r\nContent-Type: text/html\r\n" + head.String() + "\r\n" + page}
	})
}

// malformedRequests are requests that nginx answers with its 400 page.
var malformedRequests = map[string][]string{
	"path escape":     get("/%zz"),
	"no slash":        get("page"),
	"no path":         {":method", "GET", ":scheme", "https", ":authority", "localhost"},
	"no authority":    {":method", "GET", ":scheme", "https", ":path", "/"},
	"no method":       {":scheme", "https", ":authority", "localhost", ":path", "/"},
	"bad method":      {":method", "GE T", ":scheme", "https", ":authority", "localhost", ":path", "/"},
	"upper case":      get("/", "X-A", "1"),
	"unknown pseudo":  get("/", ":x", "1"),
	"late pseudo":     {":method", "GET", ":scheme", "https", ":authority", "localhost", "x-a", "1", ":path", "/"},
	"host differs":    get("/", "host", "other.example"),
	"connection":      get("/", "connection", "close"),
	"te":              get("/", "te", "gzip"),
	"bad length":      get("/", "content-length", "a"),
	"connect":         {":method", "CONNECT", ":authority", "localhost:443"},
	"extended":        {":method", "CONNECT", ":protocol", "websocket", ":scheme", "https", ":authority", "localhost", ":path", "/"},
	"malformed twice": get("page", "connection", "close"),
}

// nginx has a page for a malformed request; http3 resets the stream, as Caddy.
func TestMasqueradeRefusesAsTheSite(t *testing.T) {
	for _, server := range []string{"nginx/1.31.11", "nginx", "Caddy", "nginx-like"} {
		t.Run(server, func(t *testing.T) {
			conn := dialMasqueradeQUIC(t, refusingSite(t, server))
			for _, name := range slices.Sorted(maps.Keys(malformedRequests)) {
				for _, end := range []bool{true, false} {
					got := askRaw(t, conn, end, malformedRequests[name]...)
					if strings.HasPrefix(server, "nginx") {
						if got.err != nil || got.get(":status") != "400" || got.get("server") != server || got.get("content-length") != "26" || got.body != "<h1>400 Bad Request</h1>\r\n" {
							t.Errorf("%s: got %v and %v", name, got.header, got.err)
						}
						continue
					}
					var reset *quic.StreamError
					if name == "connect" || name == "extended" { // the site takes any method, and a 200 would be a tunnel
						if got.err != nil || got.get(":status") != "405" || got.get("server") != server {
							t.Errorf("%s: got %v and %v, want 405", name, got.header, got.err)
						}
					} else if !errors.As(got.err, &reset) || reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeMessageError) {
						t.Errorf("%s: got %v and %v, want a reset", name, got.header, got.err)
					}
				}
			}
			if got := askRaw(t, conn, true, append([]string{":method", "HEAD"}, get("page")[2:]...)...); strings.HasPrefix(server, "nginx") && (got.get("content-length") != "26" || got.body != "") {
				t.Errorf("HEAD got %v and %q", got.header, got.body)
			}
			if got := askRaw(t, conn, true, get("/")...); got.err != nil || got.body != "page" {
				t.Errorf("a page after them: got %v and %v", got.header, got.err)
			}
		})
	}
}

// An unreachable site has no page, and the visitor no wait for one.
func TestMasqueradeRefusesWithoutTheSite(t *testing.T) {
	site := httptest.NewServer(nil)
	site.Close()
	got := askRaw(t, dialMasqueradeQUIC(t, site.URL), true, get("page")...)
	var reset *quic.StreamError
	if !errors.As(got.err, &reset) || reset.ErrorCode != quic.StreamErrorCode(http3.ErrCodeMessageError) {
		t.Errorf("got %v and %v, want a reset", got.header, got.err)
	}
}

// The authentication of a user is none of what nginx refuses.
func TestAuthenticationIsNoMalformedRequest(t *testing.T) {
	conn := dialMasqueradeQUIC(t, refusingSite(t, "nginx"))
	got := askRaw(t, conn, true, ":method", "POST", ":scheme", "https", ":authority", URLHost, ":path", URLPath, "hysteria-auth", "test", "hysteria-cc-rx", "0")
	if got.get(":status") != "233" {
		t.Errorf("a user got %v and %v", got.header, got.err)
	}
}

func TestRefusesConnectionFields(t *testing.T) {
	for server, want := range map[string]bool{
		"nginx": true, "nginx/1.31.0": true, "nginx/1.31.11": true, "nginx/1.32.0": true, "nginx/2.0.0": true, "openresty/1.27.1.2": true,
		"nginx/1.30.4": false, "nginx/1.26.3": false, "Caddy": false, "": false,
	} {
		if got := refusesConnectionFields(server); got != want {
			t.Errorf("%q: got %v", server, got)
		}
	}
}

// What Caddy itself does differently over HTTP/3 than over HTTP/1.1, or than
// nginx: an answer without a body has the length 0 if the site names none, HTTP/3 is not announced,
// and "abort" is an internal error.
func TestMasqueradeOfCaddyOverHTTP3(t *testing.T) {
	for _, named := range []string{"Server: Caddy\r\n", "Via: 1.1 Caddy\r\nServer: gunicorn\r\n", "Server: nginx\r\n", "X-Other: 1\r\n"} {
		caddy := strings.Contains(named, "Caddy")
		conn := dialMasqueradeQUIC(t, writtenSite(t, func(r *http.Request) []string {
			if r.URL.Path == "/abort" {
				return nil
			}
			if r.URL.Path == "/204" {
				return []string{"HTTP/1.1 204 No Content\r\nConnection: close\r\n" + named + "\r\n"}
			}
			return []string{"HTTP/1.1 404 Not Found\r\nConnection: close\r\nAlt-Svc: h3=\":443\"\r\n" + named + "\r\n"}
		}))
		got := askRaw(t, conn, true, append([]string{":method", "HEAD"}, get("/")[2:]...)...)
		length, announced, code := "", `h3=":443"`, http3.ErrCodeGeneralProtocolError
		if caddy {
			length, announced, code = "0", "", http3.ErrCodeInternalError
		}
		if got.err != nil || got.get("content-length") != length || got.get("alt-svc") != announced {
			t.Errorf("%q: HEAD got %v and %v", named, got.header, got.err)
		}
		if got = askRaw(t, conn, true, get("/204")...); got.err != nil || got.get("content-length") != length {
			t.Errorf("%q: 204 got %v and %v", named, got.header, got.err)
		}
		got = askRaw(t, conn, true, get("/abort")...)
		var reset *quic.StreamError
		if !errors.As(got.err, &reset) || reset.ErrorCode != quic.StreamErrorCode(code) {
			t.Errorf("%q: a site that hung up made %v and %v", named, got.header, got.err)
		}
	}
}

// What a slow site has sent so far reaches the visitor before the rest.
func TestMasqueradeHoldsNothingBack(t *testing.T) {
	masquerade, err := NewMasquerade(t.Context(), &Config{MasqType: "proxy", MasqUrl: "http://localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if wait := masquerade.(*httputil.ReverseProxy).FlushInterval; wait <= 0 || wait > 10*time.Millisecond {
		t.Errorf("an answer waits for %v", wait)
	}
	for _, server := range []string{"nginx", "Caddy"} {
		next := make(chan struct{}, 3)
		site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", server)
			w.Header().Set("Content-Length", "2")
			for _, part := range []string{"", "a", "b"} {
				io.WriteString(w, part)
				http.NewResponseController(w).Flush()
				select {
				case <-next:
				case <-r.Context().Done():
					return
				}
			}
		}))
		defer site.Close()
		stream := openRequest(t, dialMasquerade(t, site.URL), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost/", nil))
		rsp, err := stream.ReadResponse()
		next <- struct{}{}
		if err != nil {
			t.Fatalf("%s: the header is held back: %v", server, err)
		}
		_, err = io.ReadFull(rsp.Body, make([]byte, 1))
		next <- struct{}{}
		if err != nil {
			t.Errorf("%s: the page is held back: %v", server, err)
		}
		next <- struct{}{}
		if rest, err := io.ReadAll(rsp.Body); err != nil || string(rest) != "b" {
			t.Errorf("%s: the page ends with %q and %v", server, rest, err)
		}
	}
}

// nginx names what its gzip_vary says with an entry of QPACK's static table, which
// is in lower case. What the application says it passes on.
func TestAnswerOrderSpellsVaryAsNginx(t *testing.T) {
	own := []string{"Server", "Date", "Content-Type", "Transfer-Encoding", "Connection", "Vary", "Etag"}
	application := []string{"Server", "Date", "Content-Type", "Transfer-Encoding", "Connection", "Etag", "Vary"}
	for _, tt := range []struct {
		names         []string
		server, value string
		major         int
		want          string
	}{
		{own, "nginx", "Accept-Encoding", 3, "accept-encoding"},
		{nil, "nginx", "Accept-Encoding", 3, "accept-encoding"}, // the site was asked over HTTP/2
		{own, "nginx", "Accept-Encoding", 2, "Accept-Encoding"},
		{own, "nginx", "Accept-Encoding, Cookie", 3, "Accept-Encoding, Cookie"},
		{application, "nginx", "Accept-Encoding", 3, "Accept-Encoding"},
		{own, "Apache", "Accept-Encoding", 3, "Accept-Encoding"},
	} {
		header := http.Header{"Server": {tt.server}, "Date": {"d"}, "Content-Type": {"t"}, "Vary": {tt.value}, "Etag": {"e"}}
		got := (&AnswerOrder{names: tt.names}).Fields(header, tt.major)
		if !slices.Contains(got, HeaderField{"Vary", tt.want}) {
			t.Errorf("%v: %v", tt, got)
		}
	}
}

// nginx before 1.31.0 answers a request in spite of the fields that only HTTP/1.1
// has. The site does not get them.
func TestMasqueradeServesConnectionFieldsAsOldNginx(t *testing.T) {
	for server, serves := range map[string]bool{"nginx/1.30.9": true, "nginx/1.31.11": false} {
		asked := make(chan http.Header, 10)
		conn := dialMasqueradeQUIC(t, writtenSite(t, func(r *http.Request) []string {
			status, page := "200 OK", "page"
			if r.RequestURI == "*" {
				status, page = "400 Bad Request", "no"
			} else {
				asked <- r.Header
			}
			answer := "HTTP/1.1 " + status + "\r\nServer: " + server + "\r\nETag: \"1\"\r\nContent-Length: " + strconv.Itoa(len(page)) + "\r\nAccept-Ranges: bytes\r\n\r\n"
			if r.Method == http.MethodHead {
				page = ""
			}
			return []string{answer + page}
		}))
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			for _, field := range [][]string{{"connection", "close"}, {"te", "gzip"}, {"upgrade", "websocket"}, {"transfer-encoding", "chunked"}} {
				got := askRaw(t, conn, true, append([]string{":method", method}, get("/a|b?c=d", append(field, "cookie", "a=1", "cookie", "b=2", "x-kept", "1")...)[2:]...)...)
				if !serves {
					if got.err != nil || got.get(":status") != "400" {
						t.Errorf("%s %s: got %v and %v", server, field[0], got.header, got.err)
					}
					continue
				}
				if want := []string{":status", "server", "etag", "content-length", "accept-ranges", "date"}; got.err != nil || got.get(":status") != "200" || !slices.Equal(got.names(), want) || (got.body == "page") != (method == http.MethodGet) {
					t.Errorf("%s %s: got %v, %q and %v", method, field[0], got.header, got.body, got.err)
					continue
				}
				if header := <-asked; header.Get(field[0]) != "" || header.Get("Cookie") != "a=1; b=2" || header.Get("X-Kept") != "1" {
					t.Errorf("%s: the site got %v", field[0], header)
				}
			}
		}
		if got := askRaw(t, conn, false, append([]string{":method", "POST"}, get("/", "connection", "close")[2:]...)...); got.err != nil || got.get(":status") != "400" {
			t.Errorf("%s: an upload got %v and %v", server, got.header, got.err)
		}
	}
}

// These requests are answered outside of http3, which would keep an answer that
// breaks off from ending the process.
func TestMasqueradeSurvivesABrokenAnswerToAMalformedRequest(t *testing.T) {
	conn := dialMasqueradeQUIC(t, writtenSite(t, func(r *http.Request) []string {
		if r.RequestURI == "*" && r.Header.Get("User-Agent") != "whole" {
			return []string{"HTTP/1.1 400 Bad Request\r\nServer: nginx/1.30.9\r\nConnection: close\r\nContent-Length: 10000\r\n\r\npart", ""}
		}
		if r.RequestURI == "*" {
			return []string{"HTTP/1.1 400 Bad Request\r\nServer: nginx/1.30.9\r\nContent-Length: 0\r\n\r\n"}
		}
		return []string{"HTTP/1.1 200 OK\r\nServer: nginx/1.30.9\r\nConnection: close\r\nContent-Length: 10000\r\n\r\npart", ""}
	}))
	for _, fields := range [][]string{get("/%zz"), get("/", "connection", "close", "user-agent", "whole")} {
		var reset *quic.StreamError
		if got := askRaw(t, conn, true, fields...); !errors.As(got.err, &reset) {
			t.Errorf("%v: got %v and %v, want a reset", fields, got.header, got.err)
		}
	}
}

// A frame of an unknown type may come ahead of a request. That of a tunnel is one for
// whoever has no password.
func TestMasqueradeAnswersBehindAnUnknownFrame(t *testing.T) {
	conn := dialMasqueradeQUIC(t, refusingSite(t, "nginx"))
	for _, kind := range []uint64{0x21, uint64(FrameTypeTCPRequest)} {
		frame := append(quicvarint.Append(quicvarint.Append(nil, kind), 3), "abc"...)
		if got := askRawAfter(t, conn, frame, true, get("/")...); got.err != nil || got.get(":status") != "200" || got.body != "page" {
			t.Errorf("%#x: got %v and %v", kind, got.header, got.err)
		}
	}
}

// Many hide the name of Caddy with "header -Server". Over TLS it still announces
// HTTP/3 in its own way.
func TestIsCaddyWithoutAName(t *testing.T) {
	for _, tt := range []struct {
		header       http.Header
		caddy, known bool
	}{
		{http.Header{"Alt-Svc": {`h3=":443"; ma=2592000`}}, true, true},
		{http.Header{"Alt-Svc": {`h3=":443"; ma=86400`}}, false, false},
		{http.Header{"Alt-Svc": {`h3=":443"; ma=2592000`}, "Server": {"nginx"}}, false, true},
		{http.Header{}, false, false},
	} {
		if caddy, known := IsCaddy(tt.header); caddy != tt.caddy || known != tt.known {
			t.Errorf("%v: got %v, %v", tt.header, caddy, known)
		}
	}
}
