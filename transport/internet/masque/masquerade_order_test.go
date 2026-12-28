package masque

import (
	"bufio"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/quic-go/qpack"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// namedSite answers "GET *" and pages as nginx or as Caddy.
func namedSite(t *testing.T, server string) string {
	page := func(status, body string) string {
		head := "Server: " + server + "\r\nDate: Sun, 27 Dec 2026 00:00:00 GMT\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\nETag: \"1\"\r\nAccept-Ranges: bytes\r\n"
		if !strings.HasPrefix(server, "nginx") {
			head = "Accept-Ranges: bytes\r\nContent-Length: %d\r\nContent-Type: text/html\r\nEtag: \"1\"\r\nServer: " + server + "\r\nDate: Sun, 27 Dec 2026 00:00:00 GMT\r\nConnection: close\r\n"
		}
		return "HTTP/1.1 " + status + "\r\n" + fmt.Sprintf(head, len(body)) + "\r\n" + body
	}
	refusal := page("400 Bad Request", "<h1>400 Bad Request</h1>")
	if !strings.HasPrefix(server, "nginx") {
		refusal = page("404 Not Found", "")
	}
	return rawSite(t, map[string]string{"": page("200 OK", "page"), "*": refusal, DefaultPath[1:]: page("405 Method Not Allowed", "")})
}

// readAnswer returns the names of the header in their order, the header and the
// body, or the reset of the stream.
func (p *http2ClientPeer) readAnswer(id uint32) (names []string, header *http2.MetaHeadersFrame, body string, reset *http2.RSTStreamFrame) {
	p.t.Helper()
	for {
		switch f := p.readFrame().(type) {
		case *http2.MetaHeadersFrame:
			require.Equal(p.t, id, f.StreamID)
			header = f
			for _, hf := range f.Fields {
				names = append(names, hf.Name)
			}
			if f.StreamEnded() {
				return names, header, body, nil
			}
		case *http2.DataFrame:
			body += string(f.Data())
			if f.StreamEnded() {
				return names, header, body, nil
			}
		case *http2.RSTStreamFrame:
			require.Equal(p.t, id, f.StreamID)
			return names, header, body, f
		}
	}
}

func page(more ...string) []string {
	return append([]string{":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/"}, more...)
}

// A header reaches a visitor in the order of the site: that of nginx, or the one
// that Caddy makes for HTTP/2.
func TestMasqueradeOrdersTheHeaderAsTheSite(t *testing.T) {
	for server, want := range map[string][]string{
		"nginx": {":status", "server", "date", "content-type", "content-length", "etag", "accept-ranges"},
		"Caddy": {":status", "accept-ranges", "content-type", "etag", "server", "content-length", "date"},
	} {
		t.Run(server, func(t *testing.T) {
			addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: namedSite(t, server)})
			peer := dialHTTP2Peer(t, addr)
			peer.writeHeaders(1, true, page()...)
			names, _, body, _ := peer.readAnswer(1)
			require.Equal(t, want, names)
			require.Equal(t, "page", body)
			if server == "Caddy" {
				return // at random over HTTP/3
			}
			names, status, body, err := askHTTP3Raw(t, addr, page()...)
			require.NoError(t, err)
			require.Equal(t, "200", status)
			require.Equal(t, want, names)
			require.Equal(t, "page", body)
		})
	}
}

// askHTTP3Raw sends fields as they are and returns what the answer says.
func askHTTP3Raw(t *testing.T, addr string, fields ...string) (names []string, status, body string, err error) {
	t.Helper()
	conn, err := quic.DialAddr(t.Context(), addr, clientTLS("h3"), &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(t.Context())
	require.NoError(t, err)
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	var block strings.Builder
	encoder := qpack.NewEncoder(&block)
	for i := 0; i < len(fields); i += 2 {
		require.NoError(t, encoder.WriteField(qpack.HeaderField{Name: fields[i], Value: fields[i+1]}))
	}
	_, err = io.WriteString(stream, string(quicvarint.Append([]byte{1}, uint64(block.Len())))+block.String())
	require.NoError(t, err)
	stream.Close()
	answer, err := io.ReadAll(stream)
	for len(answer) > 0 {
		kind := answer[0]
		length, n, parseErr := quicvarint.Parse(answer[1:])
		require.NoError(t, parseErr)
		frame := answer[1+n:][:length]
		answer = answer[1+n+int(length):]
		if kind == 0 {
			body += string(frame)
			continue
		}
		for next := qpack.NewDecoder().Decode(frame); ; {
			f, err := next()
			if err != nil {
				require.ErrorIs(t, err, io.EOF)
				break
			}
			names = append(names, f.Name)
			if f.Name == ":status" {
				status = f.Value
			}
		}
	}
	return names, status, body, err
}

// nginx answers a malformed request with its 400 page. Go, and so Caddy, resets
// the stream, but has a text for the fields that only HTTP/1.1 knows.
func TestMasqueradeRefusesAsTheSite(t *testing.T) {
	const (
		reset = "reset"
		text  = "text"
		same  = "same" // the page as if nothing were wrong
	)
	type want struct{ nginx, old, caddy, other string }
	always := want{"400", "400", reset, reset}
	for name, tt := range map[string]struct {
		fields []string
		want   want
	}{
		"path escape":    {[]string{":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/%zz"}, always},
		"no slash":       {[]string{":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "page"}, always},
		"no path":        {[]string{":method", "GET", ":scheme", "https", ":authority", "site.example"}, always},
		"no scheme":      {[]string{":method", "GET", ":authority", "site.example", ":path", "/"}, always},
		"upper case":     {page("X-A", "1"), always},
		"unknown pseudo": {page(":x", "1"), always},
		"no authority":   {[]string{":method", "GET", ":scheme", "https", ":path", "/"}, want{"400", "400", same, same}},
		"connection":     {page("connection", "close"), want{"400", same, text, same}},
		"te":             {page("te", "gzip"), want{"400", same, text, same}},
		"te trailers":    {page("te", "trailers"), want{same, same, same, same}},
	} {
		for server, want := range map[string]string{"nginx/1.31.11": tt.want.nginx, "nginx/1.26.3": tt.want.old, "Caddy": tt.want.caddy, "site": tt.want.other} {
			t.Run(name+" "+server, func(t *testing.T) {
				addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: namedSite(t, server)})
				peer := dialHTTP2Peer(t, addr)
				for i, end := range []bool{true, false} {
					id := uint32(2*i + 1)
					peer.writeHeaders(id, end, tt.fields...)
					_, header, body, rst := peer.readAnswer(id)
					if want == reset {
						require.NotNil(t, rst)
						require.Equal(t, http2.ErrCodeProtocol, rst.ErrCode)
						continue
					}
					require.Nil(t, rst)
					status, kind := "200", "text/html"
					switch want {
					case "400":
						status = "400"
						require.Equal(t, "<h1>400 Bad Request</h1>", body)
					case text:
						status, kind = "400", "text/plain; charset=utf-8"
						require.Contains(t, []string{"request header \"Connection\" is not valid in HTTP/2\n", "request header \"TE\" may only be \"trailers\" in HTTP/2\n"}, body)
					case same:
						require.Equal(t, "page", body)
					}
					require.Equal(t, status, header.PseudoValue("status"))
					for _, f := range header.RegularFields() {
						if f.Name == "content-type" {
							require.Equal(t, kind, f.Value)
						}
					}
					if !end { // nobody wants the rest of the request
						f, ok := peer.readFrame().(*http2.RSTStreamFrame)
						require.True(t, ok)
						require.Equal(t, http2.ErrCodeNo, f.ErrCode)
					}
				}
				peer.writeHeaders(5, true, page()...)
				_, _, body, _ := peer.readAnswer(5)
				require.Equal(t, "page", body)
			})
		}
	}
}

// The same over HTTP/3, where the tunnel of whoever is no user is refused as
// malformed as well: nginx knows no CONNECT there.
func TestMasqueradeRefusesAsTheSiteOverHTTP3(t *testing.T) {
	tunnel := []string{":method", "CONNECT", ":protocol", "connect-ip", ":scheme", "https", ":authority", "site.example", ":path", DefaultPath, "capsule-protocol", "?1"}
	for _, fields := range [][]string{page("connection", "close"), page("X-A", "1"), {":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "page"}, tunnel} {
		names, status, body, err := askHTTP3Raw(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: namedSite(t, "nginx/1.31.11")}), fields...)
		require.NoError(t, err)
		require.Equal(t, "400", status)
		require.True(t, slices.Contains(names, "etag"), "%v", names)
		require.Equal(t, "<h1>400 Bad Request</h1>", body)

		_, status, body, err = askHTTP3Raw(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: namedSite(t, "Caddy")}), fields...)
		if fields[1] == http.MethodConnect {
			require.NoError(t, err)
			require.Equal(t, "405", status)
			continue
		}
		var reset *quic.StreamError
		require.ErrorAs(t, err, &reset, "%q", body)
		require.Equal(t, quic.StreamErrorCode(http3.ErrCodeMessageError), reset.ErrorCode)
	}
}

// The masquerades without a site have no page for a malformed request, but a
// string that calls itself nginx has the header in its order.
func TestMasqueradeOfAStringRefusesNothing(t *testing.T) {
	addr := listenMasquerade(t, &Masquerade{Type: "string", String_: "page", StringHeaders: map[string]string{"Server": "nginx"}})
	peer := dialHTTP2Peer(t, addr)
	peer.writeHeaders(1, true, page("X-A", "1")...)
	_, _, _, rst := peer.readAnswer(1)
	require.NotNil(t, rst)
	peer.writeHeaders(3, true, page()...)
	names, _, body, _ := peer.readAnswer(3)
	require.Equal(t, []string{":status", "server", "date", "content-type", "content-length"}, names)
	require.Equal(t, "page", body)
	names, _, body, err := askHTTP3Raw(t, addr, page()...)
	require.NoError(t, err)
	require.Equal(t, []string{":status", "server", "date", "content-type", "content-length"}, names)
	require.Equal(t, "page", body)
}

// nginx answers a malformed HEAD without its page, which a client would take for the
// next answer.
func TestMasqueradeRefusesAHeadWithoutAPage(t *testing.T) {
	peer := dialHTTP2Peer(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: namedSite(t, "nginx/1.31.11")}))
	peer.writeHeaders(1, true, ":method", "HEAD", ":scheme", "https", ":authority", "site.example", ":path", "page")
	for {
		header, ok := peer.readFrame().(*http2.MetaHeadersFrame)
		if !ok {
			continue
		}
		require.Equal(t, "400", header.PseudoValue("status"))
		require.True(t, header.StreamEnded())
		return
	}
}

// An old nginx serves a request with connection headers. If it breaks off, that is no
// end of the page either.
func TestMasqueradePassesOnABrokenAnswerWithoutConnectionFields(t *testing.T) {
	site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		r, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		if r.RequestURI == "*" {
			io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nServer: nginx/1.26.3\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nServer: nginx/1.26.3\r\nContent-Length: 8\r\n\r\nhalf")
	})
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String()})
	for _, fields := range [][]string{page(), page("connection", "close")} {
		_, _, body, err := askHTTP3Raw(t, addr, fields...)
		var reset *quic.StreamError
		require.ErrorAs(t, err, &reset, "%q", body)
	}
}

// nginx refuses a POST for a file when it has the header, and says so also if the
// body is there by then. A site that hangs up is one that does "return 444", or
// "abort" if it is Caddy.
func TestMasqueradeResetsAsTheSite(t *testing.T) {
	for server, want := range map[string]struct {
		refused bool
		hungUp  http2.ErrCode
	}{"nginx": {true, http2.ErrCodeProtocol}, "Caddy": {false, http2.ErrCodeInternal}} {
		t.Run(server, func(t *testing.T) {
			// It answers when it has the body, so the visitor's stream has ended by then.
			site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
				r, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil || r.URL.Path != "/file" {
					return
				}
				if body, err := io.ReadAll(r.Body); err != nil || string(body) != "data" {
					t.Errorf("the site got %q, %v", body, err)
				}
				io.WriteString(conn, "HTTP/1.1 405 Not Allowed\r\nServer: "+server+"\r\nAlt-Svc: h3=\":443\"\r\nContent-Length: 4\r\nConnection: close\r\n\r\npage")
			})
			addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String()})
			peer := dialHTTP2Peer(t, addr)
			peer.writeHeaders(1, false, ":method", "POST", ":scheme", "https", ":authority", "site.example", ":path", "/file", "content-length", "4")
			require.NoError(t, peer.fr.WriteData(1, true, []byte("data")))
			names, _, body, _ := peer.readAnswer(1)
			require.Equal(t, "page", body)
			require.Contains(t, names, "alt-svc")
			if want.refused {
				reset, ok := peer.readFrame().(*http2.RSTStreamFrame)
				require.True(t, ok)
				require.Equal(t, http2.ErrCodeNo, reset.ErrCode)
			}
			peer.writeHeaders(3, true, ":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/none")
			_, header, _, reset := peer.readAnswer(3)
			require.Nil(t, header)
			require.Equal(t, want.hungUp, reset.ErrCode)
		})
	}
}
