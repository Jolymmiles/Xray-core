package masque

import (
	"bufio"
	"bytes"
	gotls "crypto/tls"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

const forwarded = "X-Forwarded-For: 192.0.2.1\r\nX-Forwarded-Host: a\r\nX-Forwarded-Proto: https\r\n"

// Only what names the visitor and the host is changed on the way to the site.
func TestRequestEditor(t *testing.T) {
	const next = "GET /next HTTP/1.1\r\nHost: a\r\n"
	for _, tt := range []struct {
		name, sent, want string
		host             string
		err              error
	}{
		{name: "one", sent: "GET / HTTP/1.1\r\nHost: a\r\nx-ODD: 1\r\n\r\n", want: "GET / HTTP/1.1\r\nHost: a\r\nx-ODD: 1\r\n" + forwarded + "\r\n"},
		{name: "two", sent: "GET / HTTP/1.1\r\nHost: a\r\n\r\n" + next + "\r\n", want: "GET / HTTP/1.1\r\nHost: a\r\n" + forwarded + "\r\n" + next + forwarded + "\r\n"},
		{
			name: "forged",
			sent: "GET / HTTP/1.1\r\nX-Forwarded-For: 1\r\nhost: a\r\nx-forwarded-HOST : b\r\n folded\r\nForwarded: for=1\r\n\tfolded\r\nX-Forwarded-Proto: http\r\nA: b\r\n\r\n",
			want: "GET / HTTP/1.1\r\nhost: a\r\nA: b\r\n" + forwarded + "\r\n",
		},
		{name: "bare LF", sent: "GET / HTTP/1.1\nX-Forwarded-For: 1\nHost: a\n\n", want: "GET / HTTP/1.1\nHost: a\n" + forwarded + "\n"},
		{name: "body", sent: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 21\r\n\r\nX-Forwarded-For: 1\r\n\r" + next + "\r\n", want: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 21\r\n" + forwarded + "\r\nX-Forwarded-For: 1\r\n\r" + next + forwarded + "\r\n"},
		{
			name: "chunked",
			sent: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked\r\n\r\n4;x=y\r\nab\r\n\r\n0A\r\n0123456789\r\n0\r\nX-Sum: 1\r\nX-Forwarded-For: 1\r\n\r\n" + next + "\r\n",
			want: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked\r\n" + forwarded + "\r\n4;x=y\r\nab\r\n\r\n0A\r\n0123456789\r\n0\r\nX-Sum: 1\r\n\r\n" + next + forwarded + "\r\n",
		},
		{name: "another host", host: "inner:81", sent: "GET / HTTP/1.1\r\nHost: a\r\n\r\n", want: "GET / HTTP/1.1\r\nHost: inner:81\r\n" + forwarded + "\r\n"},
		{name: "whole address", host: "inner:81", sent: "GET http://user@b:80/x?y HTTP/1.1\r\nHost: a\r\n\r\nGET  HTTPS://b?y HTTP/1.1\r\nHost: a\r\n\r\n", want: "GET /x?y HTTP/1.1\r\nHost: inner:81\r\n" + strings.Replace(forwarded, "Host: a", "Host: b:80", 1) + "\r\nGET  /?y HTTP/1.1\r\nHost: inner:81\r\n" + strings.Replace(forwarded, "Host: a", "Host: b", 1) + "\r\n"},
		{name: "whole address and its host", sent: "GET http://b/x HTTP/1.1\r\nHost: a\r\n\r\n", want: "GET http://b/x HTTP/1.1\r\nHost: a\r\n" + strings.Replace(forwarded, "Host: a", "Host: b", 1) + "\r\n"},
		{name: "no address", host: "inner:81", sent: "GET b:// HTTP/1.1\r\n\r\nCONNECT b:443 HTTP/1.1\r\n\r\nOPTIONS * HTTP/1.1\r\n\r\n", want: "GET / HTTP/1.1\r\n" + strings.Replace(forwarded, "Host: a", "Host: ", 1) + "\r\nCONNECT b:443 HTTP/1.1\r\n" + strings.Replace(forwarded, "Host: a", "Host: ", 1) + "\r\nOPTIONS * HTTP/1.1\r\n" + strings.Replace(forwarded, "Host: a", "Host: ", 1) + "\r\n"},
		{name: "empty line first", sent: "\r\n" + next + "\r\n", want: "\r\n" + next + forwarded + "\r\n"},
		{name: "in the middle", sent: "GET / HT", want: "GET / HT"},
		{name: "in the middle of a field", sent: "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 1", want: "GET / HTTP/1.1\r\nHost: a\r\n"},
		{name: "a length and chunks", sent: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n" + next + "\r\n", want: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n" + forwarded + "\r\n1\r\na\r\n0\r\n\r\n" + next + forwarded + "\r\n"},
		{name: "two lengths and chunks", sent: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "a length and chunks for HTTP/1.0", sent: "POST / HTTP/1.0\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + next, want: "POST / HTTP/1.0\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "a length and chunks for HTTP/1.1 and something", sent: "POST / HTTP/1.1 HTTP/1.0\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + next, want: "POST / HTTP/1.1 HTTP/1.0\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "the same length twice", sent: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nbody" + next + "\r\n", want: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 4\r\n" + forwarded + "\r\nbody" + next + forwarded + "\r\n"},
		{name: "two lengths", sent: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 5\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "signed length", sent: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +4\r\n\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +4\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "another coding", sent: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "coded twice", sent: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "folded length", sent: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n 0\r\n\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n 0\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "a length with a space", sent: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length : 40\r\n\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length : 40\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "no length", sent: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length\u2003: 40\r\n\r\n" + next + "X-Forwarded-For: 1\r\n\r\n", want: "POST / HTTP/1.1\r\nHost: a\r\nContent-Length\u2003: 40\r\n" + forwarded + "\r\n" + next + forwarded + "\r\n"},
		{name: "no chunks", sent: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chun\u212aed\r\n\r\n0\r\n\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chun\u212aed\r\n" + forwarded + "\r\n", err: errUnclearRequest},
		{name: "bad chunk", sent: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n" + forwarded + "\r\nxyz\r\n", err: errUnclearRequest},
		{name: "chunk without an end", sent: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nab\r\n" + next, want: "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n" + forwarded + "\r\n1\r\nab\r\n", err: errUnclearRequest},
		{name: "long field", sent: "GET / HTTP/1.1\r\nHost: a\r\nX: " + strings.Repeat("a", maxEditedLine) + "\r\nX-Forwarded-For: 1\r\n\r\n", want: "GET / HTTP/1.1\r\nHost: a\r\nX: " + strings.Repeat("a", maxEditedLine-3), err: errUnclearRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for how, r := range map[string]io.Reader{"at once": strings.NewReader(tt.sent), "in bytes": iotest.OneByteReader(strings.NewReader(tt.sent))} {
				var got bytes.Buffer
				err := (&requestEditor{forwardedFor: "192.0.2.1", host: tt.host}).copy(&got, r, nil)
				require.Equal(t, tt.err, err, how)
				require.Equal(t, tt.want, got.String(), how)
			}
		})
	}
}

// What the site answers reaches the visitor byte for byte also if the requests
// are changed on their way, or go over TLS.
func TestMasqueradeHTTP1KeepsTheAnswersOfTheSite(t *testing.T) {
	const page = "HTTP/1.1 302 Moved Temporarily\r\nServer: nginx\r\nETag: \"1\"\r\nX-XSS-Protection: 1\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
	got := make(chan string, 4)
	serve := func(conn stdnet.Conn) {
		for {
			var request strings.Builder
			for b := make([]byte, 1); !strings.HasSuffix(request.String(), "\r\n\r\n"); {
				if _, err := io.ReadFull(conn, b); err != nil {
					return
				}
				request.Write(b)
			}
			got <- request.String()
			io.WriteString(conn, page)
		}
	}
	plain := bareSite(t, "tcp", "127.0.0.1:0", serve).Addr().String()
	secure := httptest.NewUnstartedServer(nil)
	secure.StartTLS()
	secure.Close()
	behindTLS := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		serve(gotls.Server(conn, &gotls.Config{Certificates: secure.TLS.Certificates, NextProtos: []string{"h2", "http/1.1"}}))
	}).Addr().String()
	for name, tt := range map[string]struct {
		masquerade *Masquerade
		want       string
	}{
		"xForwarded":  {&Masquerade{Url: "http://" + plain, UrlXForwarded: true}, "Host: a\r\n" + strings.Replace(forwarded, "192.0.2.1", "127.0.0.1", 1)},
		"rewriteHost": {&Masquerade{Url: "http://" + plain, UrlRewriteHost: true}, "Host: " + plain + "\r\n"},
		"https":       {&Masquerade{Url: "https://" + behindTLS, UrlInsecure: true}, "Host: a\r\n"},
		"all":         {&Masquerade{Url: "https://" + behindTLS, UrlInsecure: true, UrlRewriteHost: true, UrlXForwarded: true}, "Host: " + behindTLS + "\r\n" + strings.Replace(forwarded, "192.0.2.1", "127.0.0.1", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			tt.masquerade.Type = "proxy"
			conn := dialHTTP1(t, listenMasquerade(t, tt.masquerade))
			for range 2 {
				_, err := io.WriteString(conn, "GET /a|b HTTP/1.1\r\nHost: a\r\n\r\n")
				require.NoError(t, err)
				answer := make([]byte, len(page))
				_, err = io.ReadFull(conn, answer)
				require.NoError(t, err)
				require.Equal(t, page, string(answer))
				require.Equal(t, "GET /a|b HTTP/1.1\r\n"+tt.want+"\r\n", receive(t, got))
			}
		})
	}
}

// A WebSocket of the site carries what no request does. What only claims to be
// one does not get past the editor.
func TestMasqueradeHTTP1SwitchesWithTheSite(t *testing.T) {
	const upgrade = "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	const frame = "X-Forwarded-For: 1\r\n\r\nX-Forwarded-For: 1\r\n"
	for _, status := range []string{"101 Switching Protocols", "200 OK"} {
		got := make(chan string, 1)
		site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
			io.ReadFull(conn, make([]byte, len(upgrade)+len(forwarded))) // 127.0.0.1 is as long as 192.0.2.1
			io.WriteString(conn, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\n\r\n")
			rest, _ := io.ReadAll(conn)
			got <- string(rest)
		})
		conn := dialHTTP1(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String(), UrlXForwarded: true}))
		_, err := io.WriteString(conn, upgrade+frame)
		require.NoError(t, err)
		_, err = io.ReadFull(conn, make([]byte, 20))
		require.NoError(t, err)
		closeWrite(conn)
		rest := receive(t, got)
		if status[:3] == "101" {
			require.Equal(t, frame, rest)
		} else {
			require.Contains(t, rest, "\r\nX-Forwarded-For: 127.0.0.1\r\n") // it is another request
		}
	}
}

// A WebSocket carries a frame when it is there and not when the visitor leaves.
func TestMasqueradeHTTP1CarriesAWebSocket(t *testing.T) {
	const upgrade = "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	const switched = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
	site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		b := bufio.NewReader(conn)
		if _, err := http.ReadRequest(b); err != nil {
			return
		}
		io.WriteString(conn, switched)
		io.Copy(conn, b)
	})
	for _, masquerade := range []*Masquerade{{}, {UrlXForwarded: true}, {UrlRewriteHost: true}} {
		masquerade.Type, masquerade.Url = "proxy", "http://"+site.Addr().String()
		conn := dialHTTP1(t, listenMasquerade(t, masquerade))
		_, err := io.WriteString(conn, upgrade)
		require.NoError(t, err)
		_, err = io.ReadFull(conn, make([]byte, len(switched)))
		require.NoError(t, err)
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		for range 2 {
			_, err = io.WriteString(conn, "frame")
			require.NoError(t, err)
			frame := make([]byte, 5)
			_, err = io.ReadFull(conn, frame)
			require.NoError(t, err)
			require.Equal(t, "frame", string(frame))
		}
	}
}

// A site may want the body before it says whether it switches.
func TestMasqueradeHTTP1UploadsWithAnUpgrade(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
	t.Cleanup(site.Close)
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL, UrlXForwarded: true})
	for _, body := range []string{"Content-Length: 4\r\n\r\nbody", "Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"} {
		conn := dialHTTP1(t, addr)
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		b := bufio.NewReader(conn)
		_, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+body)
		require.NoError(t, err)
		for range 2 {
			rsp, err := http.ReadResponse(b, nil)
			require.NoError(t, err)
			got, err := io.ReadAll(rsp.Body)
			require.NoError(t, err)
			require.Equal(t, "body", string(got))
			_, err = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbody")
			require.NoError(t, err)
		}
	}
}

// Requests that go on in another protocol would not be looked at.
func TestMasqueradeHTTP1HidesNoRequestsInAnUpgrade(t *testing.T) {
	const switched = "HTTP/1.1 101 Switching Protocols\r\n\r\n"
	const hidden = "GET /hidden HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 1\r\n\r\n"
	for _, to := range []string{"h2c", "websocket, H2C", "TLS/1.0"} {
		got := make(chan string, 1)
		site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
			b := bufio.NewReader(conn)
			if _, err := http.ReadRequest(b); err != nil {
				return
			}
			io.WriteString(conn, switched)
			if r, err := http.ReadRequest(b); err == nil {
				got <- r.Header.Get("X-Forwarded-For")
			}
		})
		conn := dialHTTP1(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String(), UrlXForwarded: true}))
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: "+to+"\r\n\r\n")
		require.NoError(t, err)
		_, err = io.ReadFull(conn, make([]byte, len(switched)))
		require.NoError(t, err)
		_, err = io.WriteString(conn, hidden)
		require.NoError(t, err)
		require.Equal(t, "127.0.0.1", receive(t, got), to)
	}
}

// A site in Go with HTTP/2 only takes who offers HTTP/1.1, and hangs up on the request.
func TestMasqueradeHTTP1OfAnHTTP2Site(t *testing.T) {
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Proto) }))
	site.Config.Protocols = new(http.Protocols)
	site.Config.Protocols.SetHTTP2(true)
	site.TLS = &gotls.Config{NextProtos: []string{"h2"}}
	site.StartTLS()
	defer site.Close()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL, UrlInsecure: true})
	for range 2 {
		require.Equal(t, "HTTP/2.0", askHTTP1(t, addr, []string{"http/1.1"}, probe{method: http.MethodGet, path: "/"}).body)
		require.Equal(t, "HTTP/2.0", askHTTP3(t, addr, probe{method: http.MethodGet, path: "/"}).body)
	}
}

// A site that serves one connection after the other, and knows no protocols.
func TestMasqueradeHTTP1OfASiteWithOneConnectionAtATime(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil)
	pair, err := gotls.X509KeyPair(certificate.ToPEM())
	require.NoError(t, err)
	listener, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}})
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
				io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npage")
			}
			conn.Close()
		}
	}()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: "https://" + listener.Addr().String(), UrlInsecure: true})
	for range 2 {
		conn := dialHTTP1(t, addr)
		conn.SetDeadline(time.Now().Add(siteDialTimeout / 2))
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		require.NoError(t, err)
		rsp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		page, err := io.ReadAll(rsp.Body)
		require.NoError(t, err)
		require.Equal(t, "page", string(page))
		conn.Close()
	}
}
