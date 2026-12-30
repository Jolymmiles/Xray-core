package masque

import (
	"bufio"
	"bytes"
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	"log"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	xlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

// answer is what a visitor sees of a response.
type answer struct {
	status int
	server string
	kind   string
	length string
	body   string
}

func answerOf(t *testing.T, rsp *http.Response) answer {
	t.Helper()
	defer rsp.Body.Close()
	body, err := io.ReadAll(rsp.Body)
	require.NoError(t, err)
	return answer{rsp.StatusCode, rsp.Header.Get("Server"), rsp.Header.Get("Content-Type"), rsp.Header.Get("Content-Length"), string(body)}
}

type probe struct {
	name   string
	method string
	path   string // empty for a CONNECT to an authority
	header map[string]string
	body   string
}

// aim puts the path in the request, which may be "*".
func (p probe) aim(t *testing.T, r *http.Request) {
	t.Helper()
	if p.path != "" {
		target, err := url.ParseRequestURI(p.path)
		require.NoError(t, err)
		r.URL.Path, r.URL.RawPath, r.URL.RawQuery = target.Path, target.RawPath, target.RawQuery
	}
}

const tunnelProtocol = ":protocol"

func connectIP(path string, header ...string) probe {
	p := probe{method: http.MethodConnect, path: path, header: map[string]string{tunnelProtocol: "connect-ip", "capsule-protocol": "?1"}}
	for i := 0; i < len(header); i += 2 {
		p.header[header[i]] = header[i+1]
	}
	return p
}

// testSite is a web server with pages of its own for what it refuses.
func testSite(t *testing.T) (*httptest.Server, *atomic.Pointer[http.Request]) {
	last := new(atomic.Pointer[http.Request])
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last.Store(r)
		w.Header().Set("Server", "site")
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.Method == http.MethodConnect:
			w.WriteHeader(http.StatusMethodNotAllowed)
			io.WriteString(w, "<h1>405 Not Allowed</h1>")
		case r.URL.Path == "/":
			io.WriteString(w, "<h1>Welcome</h1>")
		case r.URL.Path == "/post":
			body, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "got %s", body)
		case r.URL.Path == "/full":
			http.NewResponseController(w).EnableFullDuplex() // or net/http reads the upload first
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			io.WriteString(w, "too large")
		case r.URL.Path == "/hints":
			w.WriteHeader(http.StatusEarlyHints)
			io.WriteString(w, "hinted")
		default:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<h1>404 Not Found</h1>")
		}
	}))
	t.Cleanup(site.Close)
	return site, last
}

// freePort returns a port that is free for UDP and TCP alike.
func freePort(t *testing.T) int {
	t.Helper()
	for range 100 {
		l, err := stdnet.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		port := l.Addr().(*stdnet.TCPAddr).Port
		conn, err := stdnet.ListenPacket("udp4", l.Addr().String())
		l.Close()
		if err != nil {
			continue
		}
		conn.Close()
		return port
	}
	t.Fatal("no free port")
	return 0
}

// listenMasquerade starts a listener whose proxy refuses everyone.
func listenMasquerade(t *testing.T, masquerade *Masquerade) string {
	t.Helper()
	_, addr := newMasqueradeListener(t, masquerade)
	return addr
}

func newMasqueradeListener(t *testing.T, masquerade *Masquerade) (internet.Listener, string) {
	t.Helper()
	return listenMasque(t, masquerade, func(_ context.Context, conn stat.Connection) {
		go func() {
			defer conn.Close()
			if sconn := conn.(*ServerConn); !sconn.Masquerade() {
				sconn.Reject(http.StatusUnauthorized, http.Header{"WWW-Authenticate": {"Basic"}})
			}
		}()
	})
}

func listenMasque(t *testing.T, masquerade *Masquerade, handler internet.ConnHandler) (internet.Listener, string) {
	t.Helper()
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	port := freePort(t)
	l, err := Listen(context.Background(), net.LocalHostIP, net.Port(port), &internet.MemoryStreamConfig{
		ProtocolName:     "masque",
		ProtocolSettings: &Config{Path: DefaultPath, Masquerade: masquerade},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{
			Certificate:  []*tls.Certificate{tls.ParseCertificate(certificate)},
			NextProtocol: []string{"h3", "h2"},
		},
	}, handler)
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	return l, "127.0.0.1:" + strconv.Itoa(port)
}

func clientTLS(alpn ...string) *gotls.Config {
	return &gotls.Config{InsecureSkipVerify: true, NextProtos: alpn} // #nosec G402 -- generated test certificate
}

func askHTTP3(t *testing.T, addr string, p probe) answer {
	t.Helper()
	transport := &http3.Transport{TLSClientConfig: clientTLS("h3"), EnableDatagrams: true, QUICConfig: &quic.Config{EnableDatagrams: true}}
	defer transport.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, p.method, "https://"+addr, strings.NewReader(p.body))
	require.NoError(t, err)
	p.aim(t, r)
	if p.method == http.MethodConnect {
		r.Body = nil
	}
	for k, v := range p.header {
		if k == tunnelProtocol {
			r.Proto = v
			continue
		}
		r.Header.Set(k, v)
	}
	rsp, err := transport.RoundTrip(r)
	require.NoError(t, err)
	return answerOf(t, rsp)
}

func dialHTTP2Peer(t *testing.T, addr string) *http2ClientPeer {
	t.Helper()
	conn, err := gotls.Dial("tcp", addr, clientTLS("h2"))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	p, _ := newHTTP2ClientPeerOn(t, conn)
	return p
}

func askHTTP2(t *testing.T, addr string, p probe) answer {
	t.Helper()
	peer := dialHTTP2Peer(t, addr)
	fields := []string{":method", p.method}
	if v := p.header[tunnelProtocol]; v != "" {
		fields = append(fields, tunnelProtocol, v)
	}
	if p.path != "" {
		fields = append(fields, ":scheme", "https", ":path", p.path)
	}
	fields = append(fields, ":authority", addr)
	for k, v := range p.header {
		if k != tunnelProtocol {
			fields = append(fields, k, v)
		}
	}
	// A CONNECT leaves its stream open, as a client that waits for its tunnel.
	peer.writeHeaders(1, p.body == "" && p.method != http.MethodConnect, fields...)
	if p.body != "" {
		require.NoError(t, peer.fr.WriteData(1, true, []byte(p.body)))
	}
	_, headers, body := peer.readResponse(1)
	status, err := strconv.Atoi(headers.PseudoValue("status"))
	require.NoError(t, err)
	a := answer{status: status, body: string(body)}
	for _, f := range headers.RegularFields() {
		switch f.Name {
		case "server":
			a.server = f.Value
		case "content-type":
			a.kind = f.Value
		case "content-length":
			a.length = f.Value
		}
	}
	return a
}

func askHTTP1(t *testing.T, addr string, alpn []string, p probe) answer {
	t.Helper()
	conn, err := gotls.Dial("tcp", addr, clientTLS(alpn...))
	require.NoError(t, err)
	defer conn.Close()
	if len(alpn) > 0 {
		require.Equal(t, alpn[0], conn.ConnectionState().NegotiatedProtocol)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return askOver(t, conn, addr, p)
}

// askOver asks over one HTTP/1.1 connection, a tunnel request by its path.
func askOver(t *testing.T, conn stdnet.Conn, host string, p probe) answer {
	t.Helper()
	transport := &http.Transport{
		DisableCompression: true,
		DialContext:        func(context.Context, string, string) (stdnet.Conn, error) { return conn, nil },
	}
	defer transport.CloseIdleConnections()
	r, err := http.NewRequest(p.method, "http://"+host+"/", strings.NewReader(p.body))
	require.NoError(t, err)
	p.aim(t, r)
	for k, v := range p.header {
		if k != tunnelProtocol {
			r.Header.Set(k, v)
		}
	}
	rsp, err := transport.RoundTrip(r)
	require.NoError(t, err)
	return answerOf(t, rsp)
}

// Whoever has no password sees the site behind the masquerade, whatever they
// ask for: the answer is the one the site itself gives.
func TestMasqueradeAnswersAsTheSite(t *testing.T) {
	site, _ := testSite(t)
	siteAddr := site.Listener.Addr().String()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL})

	named := func(name string, p probe) probe {
		p.name = name
		return p
	}
	for _, p := range []probe{
		{name: "home page", method: http.MethodGet, path: "/"},
		{name: "missing page", method: http.MethodGet, path: "/missing"},
		{name: "tunnel path with GET", method: http.MethodGet, path: DefaultPath},
		{name: "post", method: http.MethodPost, path: "/post", body: "data"},
		{name: "early hints", method: http.MethodGet, path: "/hints"},
		named("tunnel without a password", connectIP(DefaultPath)),
		named("tunnel with a wrong password", connectIP(DefaultPath, "authorization", "Basic dTp3cm9uZw==")),
		named("tunnel on another path", connectIP("/other")),
		named("tunnel without capsules", connectIP(DefaultPath, "capsule-protocol", "?0")),
		named("another protocol", connectIP(DefaultPath, tunnelProtocol, "websocket")),
		{name: "forward proxy request", method: http.MethodConnect},
	} {
		t.Run(p.name, func(t *testing.T) {
			conn, err := stdnet.Dial("tcp", siteAddr)
			require.NoError(t, err)
			defer conn.Close()
			want := askOver(t, conn, addr, p)
			require.Equal(t, "site", want.server)

			require.Equal(t, want, askHTTP3(t, addr, p), "HTTP/3")
			require.Equal(t, want, askHTTP2(t, addr, p), "HTTP/2")
			require.Equal(t, want, askHTTP1(t, addr, []string{"http/1.1"}, p), "HTTP/1.1")
			require.Equal(t, want, askHTTP1(t, addr, nil, p), "without ALPN")
		})
	}
}

// The site learns the visitor's address, and nothing that a failed login or
// the visitor's own forwarding headers would put there.
func TestMasqueradeRequestAtTheSite(t *testing.T) {
	site, last := testSite(t)
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL, UrlXForwarded: true})
	overHTTP1 := func(t *testing.T, addr string, p probe) answer { return askHTTP1(t, addr, []string{"http/1.1"}, p) }
	for name, ask := range map[string]func(*testing.T, string, probe) answer{"h3": askHTTP3, "h2": askHTTP2, "http/1.1": overHTTP1} {
		t.Run(name, func(t *testing.T) {
			ask(t, addr, connectIP(DefaultPath, "authorization", "Basic dTp3cm9uZw==", "x-forwarded-for", "192.0.2.1"))
			r := last.Load()
			require.Equal(t, http.MethodConnect, r.Method)
			require.Equal(t, addr, r.Host)
			require.Equal(t, "127.0.0.1", r.Header.Get("X-Forwarded-For"))
			require.Equal(t, "https", r.Header.Get("X-Forwarded-Proto"))
			require.Empty(t, r.Header.Get("Authorization"))
			require.Empty(t, r.Header.Get("Capsule-Protocol"))

			ask(t, addr, probe{method: http.MethodGet, path: "/", header: map[string]string{"authorization": "Basic dTpw"}})
			require.Equal(t, "Basic dTpw", last.Load().Header.Get("Authorization"), "a login of the site itself")
			require.Equal(t, "https", last.Load().Header.Get("X-Forwarded-Proto"))
		})
	}
}

// The site may listen on a Unix socket, written as Hysteria takes it.
func TestMasqueradeUnixSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site.sock")
	l, err := stdnet.Listen("unix", path)
	require.NoError(t, err)
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		fmt.Fprintf(w, "%s for %s", r.Host, r.Header.Get("X-Forwarded-For"))
	}))
	site.Listener.Close()
	site.Listener = l
	site.Start()
	defer site.Close()
	for _, url := range []string{"unix://" + path, path} {
		addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: url, UrlXForwarded: true})
		for name, ask := range map[string]func(*testing.T, string, probe) answer{"h3": askHTTP3, "h2": askHTTP2} {
			page := ask(t, addr, probe{method: http.MethodGet, path: "/"})
			require.Equal(t, http.StatusOK, page.status, name)
			require.Equal(t, addr+" for 127.0.0.1", page.body, name)
			refused := ask(t, addr, connectIP(DefaultPath, "authorization", "Basic dTp3cm9uZw=="))
			require.Equal(t, http.StatusMethodNotAllowed, refused.status, name)
			require.Equal(t, page.body, refused.body, name)
		}
	}
}

// The site itself answers a request for "*", nginx with a 400 and its page. Go's
// server has an empty 200 of its own for OPTIONS, and ReverseProxy asks for "/*".
func TestMasqueradeLeavesTheAsteriskToTheSite(t *testing.T) {
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "site")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, "%s %s", r.Method, r.RequestURI)
	}))
	site.Config.DisableGeneralOptionsHandler = true
	site.Start()
	defer site.Close()
	overHTTP1 := func(t *testing.T, addr string, p probe) answer { return askHTTP1(t, addr, []string{"http/1.1"}, p) }
	for name, ask := range map[string]func(*testing.T, string, probe) answer{"h3": askHTTP3, "h2": askHTTP2, "http/1.1": overHTTP1} {
		t.Run(name, func(t *testing.T) {
			proxied := []string{
				listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL}),
				listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL + "/root?lang=en"}),
			}
			local := listenMasquerade(t, &Masquerade{Type: "string", String_: "page", StringHeaders: map[string]string{"Server": "site"}})
			for _, method := range []string{http.MethodOptions, http.MethodGet} {
				if name == "h3" && method != http.MethodOptions {
					continue // quic-go refuses it as malformed
				}
				for _, addr := range proxied {
					got := ask(t, addr, probe{method: method, path: "*"})
					require.Equal(t, answer{http.StatusBadRequest, "site", "text/plain; charset=utf-8", got.length, method + " *"}, got)
				}
				got := ask(t, local, probe{method: method, path: "*"})
				require.Equal(t, answer{http.StatusOK, "site", "text/plain; charset=utf-8", "4", "page"}, got)
			}
		})
	}
}

// Go's server answered OPTIONS * before the limit for uploads was set.
func TestServeHTTP1DropsAStalledUploadToTheAsterisk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := stdnet.Pipe()
		defer client.Close()
		start := time.Now()
		go io.WriteString(client, "OPTIONS * HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nab")
		go io.Copy(io.Discard, client)
		time.AfterFunc(10*stallTimeout, func() { client.Close() })
		serveHTTP1(context.Background(), newVisitorConn(socketConn{server}), http.NotFoundHandler(), func() time.Duration { return siteIdleTimeout })
		require.LessOrEqual(t, time.Since(start), 2*stallTimeout)
	})
}

// A string can have the status of a preliminary answer, after which another
// status would follow.
func TestMasqueradeStringHasOneStatus(t *testing.T) {
	addr := listenMasquerade(t, &Masquerade{Type: "string", String_: "page", StringStatusCode: http.StatusEarlyHints})
	conn, err := gotls.Dial("tcp", addr, clientTLS("http/1.1"))
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(got), "HTTP/1.1 200 "), "%q", got)

	p := dialHTTP2Peer(t, addr)
	p.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", addr, ":path", "/")
	informational, headers, body := p.readResponse(1)
	require.Empty(t, informational)
	require.Equal(t, "200", headers.PseudoValue("status"))
	require.Equal(t, "page", string(body))
}

// A site that accepts CONNECT must not make a refused tunnel look open.
func TestMasqueradeNeverOpensATunnel(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer site.Close()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL})
	require.Equal(t, http.StatusMethodNotAllowed, askHTTP3(t, addr, connectIP(DefaultPath)).status)
	require.Equal(t, http.StatusMethodNotAllowed, askHTTP2(t, addr, connectIP(DefaultPath)).status)
}

// The answer to an upload may come before its end.
func TestMasqueradeAnswersBeforeTheUploadEnds(t *testing.T) {
	site, _ := testSite(t)
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL})
	p := dialHTTP2Peer(t, addr)
	p.writeHeaders(1, false, ":method", "POST", ":scheme", "https", ":authority", addr, ":path", "/full")
	require.NoError(t, p.fr.WriteData(1, false, make([]byte, 16<<10)))
	_, headers, body := p.readResponse(1)
	require.Equal(t, "413", headers.PseudoValue("status"))
	require.Equal(t, "too large", string(body))
}

func TestMasqueradeWithoutASite(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("page"), 0o644))
	for _, c := range []struct {
		masquerade   *Masquerade
		home, tunnel int
	}{
		{&Masquerade{Type: "file", File: dir}, http.StatusOK, http.StatusMethodNotAllowed},
		{&Masquerade{Type: "string", String_: "page"}, http.StatusOK, http.StatusMethodNotAllowed},
		{&Masquerade{Type: "string", String_: "page", StringHeaders: map[string]string{"Content-Encoding": "identity"}}, http.StatusOK, http.StatusMethodNotAllowed},
		{&Masquerade{Type: "string", String_: "page", StringStatusCode: http.StatusNoContent}, http.StatusNoContent, http.StatusMethodNotAllowed},
		{&Masquerade{Type: "string", String_: "page", StringStatusCode: http.StatusNotModified}, http.StatusNotModified, http.StatusMethodNotAllowed},
		{&Masquerade{Type: "404"}, http.StatusNotFound, http.StatusNotFound},
	} {
		t.Run(c.masquerade.Type, func(t *testing.T) {
			addr := listenMasquerade(t, c.masquerade)
			for name, ask := range map[string]func(*testing.T, string, probe) answer{"h3": askHTTP3, "h2": askHTTP2} {
				home := ask(t, addr, probe{method: http.MethodGet, path: "/"})
				require.Equal(t, c.home, home.status, name)
				require.Equal(t, home, askHTTP1(t, addr, []string{"http/1.1"}, probe{method: http.MethodGet, path: "/"}), name)
				if c.home == http.StatusOK {
					require.Equal(t, "page", home.body, name)
				}
				wrong := ask(t, addr, connectIP(DefaultPath, "authorization", "Basic dTp3cm9uZw=="))
				require.Equal(t, c.tunnel, wrong.status, name)
				require.Equal(t, wrong, ask(t, addr, connectIP("/other")), name)
			}
		})
	}
}

// Without a masquerade the listener answers as before.
func TestNoMasquerade(t *testing.T) {
	addr := listenMasquerade(t, nil)
	for name, ask := range map[string]func(*testing.T, string, probe) answer{"h3": askHTTP3, "h2": askHTTP2} {
		require.Equal(t, http.StatusNotFound, ask(t, addr, probe{method: http.MethodGet, path: "/"}).status, name)
		require.Equal(t, http.StatusMethodNotAllowed, ask(t, addr, probe{method: http.MethodGet, path: DefaultPath}).status, name)
		require.Equal(t, http.StatusUnauthorized, ask(t, addr, connectIP(DefaultPath)).status, name)
	}
	conn, err := gotls.Dial("tcp", addr, clientTLS("http/1.1"))
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}

func TestMasqueradeUnknownType(t *testing.T) {
	_, err := newMasquerade(context.Background(), &Masquerade{Type: "site"})
	require.Error(t, err)
}

// Close ends the HTTP/1.1 connections of the visitors as well.
func TestListenerCloseEndsVisitors(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	l, err := Listen(context.Background(), net.LocalHostIP, net.Port(freePort(t)), &internet.MemoryStreamConfig{
		ProtocolSettings: &Config{Path: DefaultPath, Masquerade: &Masquerade{Type: "string", String_: "page"}},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{Certificate: []*tls.Certificate{tls.ParseCertificate(certificate)}, NextProtocol: []string{http2.NextProtoTLS}},
	}, func(context.Context, stat.Connection) {})
	require.NoError(t, err)
	conn, err := gotls.Dial("tcp", l.Addr().String(), clientTLS("http/1.1"))
	require.NoError(t, err)
	defer conn.Close()
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
	require.NoError(t, err)
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Read(make([]byte, 1<<10))
	require.NoError(t, err)
	require.NoError(t, l.Close())
	_, err = io.Copy(io.Discard, conn)
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
}

// A visitor sees that the site broke off its answer, to a refused tunnel too.
func TestMasqueradeOfABrokenAnswer(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, "half of")
		http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}))
	site.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer site.Close()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL})

	for _, tunnel := range []bool{false, true} {
		transport := &http3.Transport{TLSClientConfig: clientTLS("h3"), EnableDatagrams: true, QUICConfig: &quic.Config{EnableDatagrams: true}}
		defer transport.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/", nil)
		require.NoError(t, err)
		p := dialHTTP2Peer(t, addr)
		if tunnel {
			r.Method, r.Proto, r.URL.Path = http.MethodConnect, "connect-ip", DefaultPath
			r.Header.Set("Capsule-Protocol", "?1")
			p.writeConnect(1)
		} else {
			p.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", addr, ":path", "/")
		}
		rsp, err := transport.RoundTrip(r)
		var body []byte
		if err == nil {
			require.Equal(t, http.StatusForbidden, rsp.StatusCode)
			body, err = io.ReadAll(rsp.Body)
			rsp.Body.Close()
		}
		// The reset may overtake what the site has said.
		var h3Err *http3.Error
		require.ErrorAs(t, err, &h3Err, "HTTP/3")
		require.True(t, h3Err.Remote)
		require.Equal(t, http3.ErrCodeInternalError, h3Err.ErrorCode)
		require.True(t, strings.HasPrefix("half of", string(body)))
		for {
			f := p.readFrame()
			if f, ok := f.(*http2.RSTStreamFrame); ok {
				require.Equal(t, http2.ErrCodeInternal, f.ErrCode)
				break
			}
			if f, ok := f.(*http2.DataFrame); ok {
				require.False(t, f.StreamEnded(), "HTTP/2")
			}
		}
	}
}

// logged collects what Xray and the standard library log during a test.
type logged struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *logged) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *logged) Handle(m xlog.Message) { io.WriteString(l, m.String()+"\n") }

func (l *logged) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func captureLogs(t *testing.T) *logged {
	l := new(logged)
	xlog.RegisterHandler(l)
	log.SetOutput(l)
	t.Cleanup(func() {
		xlog.RegisterHandler(xlog.NewLogger(xlog.CreateStdoutLogWriter()))
		log.SetOutput(os.Stderr)
	})
	return l
}

// awaitSite waits for a signal of the site behind the masquerade.
func awaitSite(t *testing.T, signal <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Fatal("the site was not " + what)
	}
}

// Any visitor can leave at any time. That is no news, a dead site is.
func TestMasqueradeLogs(t *testing.T) {
	for _, started := range []bool{false, true} {
		t.Run(fmt.Sprintf("visitor leaves, answer started %v", started), func(t *testing.T) {
			asked, left := make(chan struct{}), make(chan struct{})
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if started {
					io.WriteString(w, "half of")
					http.NewResponseController(w).Flush()
				}
				close(asked)
				<-r.Context().Done()
				close(left)
			}))
			defer site.Close()
			defer site.CloseClientConnections() // ends a request that a failure left there
			logs := captureLogs(t)
			l, addr := newMasqueradeListener(t, &Masquerade{Type: "proxy", Url: site.URL})
			p := dialHTTP2Peer(t, addr)
			p.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", addr, ":path", "/")
			awaitSite(t, asked, "asked for the page")
			require.NoError(t, p.fr.WriteRSTStream(1, http2.ErrCodeCancel))
			awaitSite(t, left, "told that the visitor left")
			p.awaitPong()
			require.NoError(t, l.Close())
			require.NotContains(t, logs.String(), "roxy error")
			require.NotContains(t, logs.String(), "ReverseProxy")
		})
	}
	// The standard library would log past the log of Xray.
	t.Run("site breaks off", func(t *testing.T) {
		site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, "half of")
			http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}))
		defer site.Close()
		logs := captureLogs(t)
		addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL})
		p := dialHTTP2Peer(t, addr)
		p.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", addr, ":path", "/")
		require.Equal(t, http2.ErrCodeInternal, p.awaitReset(1))
		require.NotContains(t, logs.String(), "ReverseProxy")
	})
	t.Run("dead site", func(t *testing.T) {
		site := httptest.NewServer(nil)
		site.Close()
		logs := captureLogs(t)
		addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL})
		p := probe{method: http.MethodGet, path: "/"}
		want := askHTTP1(t, addr, []string{"http/1.1"}, p)
		require.Equal(t, answer{status: http.StatusBadGateway, length: "0"}, want)
		require.Equal(t, want, askHTTP3(t, addr, p))
		peer := dialHTTP2Peer(t, addr)
		peer.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", addr, ":path", "/")
		_, headers, _ := peer.readResponse(1)
		fields := map[string]string{}
		for _, f := range headers.Fields {
			fields[f.Name] = f.Value
		}
		require.Equal(t, "502", fields[":status"])
		require.Equal(t, "0", fields["content-length"])
		require.NotEmpty(t, fields["date"])
		require.Contains(t, logs.String(), "HTTP reverse proxy error")
	})
}

// A request cut off by its visitor or by the end of the listener must not end
// as an empty page, which a browser would keep.
func TestMasqueradeNeverMakesUpAPage(t *testing.T) {
	asked := make(chan struct{}, 2)
	site := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		<-r.Context().Done()
	}))
	defer site.Close()
	defer site.CloseClientConnections() // ends a request that a failure left there

	t.Run("half-closed", func(t *testing.T) {
		addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL, UrlXForwarded: true})
		conn, err := gotls.Dial("tcp", addr, clientTLS("http/1.1"))
		require.NoError(t, err)
		defer conn.Close()
		_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		require.NoError(t, err)
		awaitSite(t, asked, "asked for the page")
		require.NoError(t, conn.CloseWrite())
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		got, err := io.ReadAll(conn)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Empty(t, got)
	})
	t.Run("listener closed", func(t *testing.T) {
		l, addr := newMasqueradeListener(t, &Masquerade{Type: "proxy", Url: site.URL})
		h1, err := gotls.Dial("tcp", addr, clientTLS("http/1.1"))
		require.NoError(t, err)
		defer h1.Close()
		_, err = io.WriteString(h1, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		require.NoError(t, err)
		h2 := dialHTTP2Peer(t, addr)
		h2.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", addr, ":path", "/")
		awaitSite(t, asked, "asked for the first page")
		awaitSite(t, asked, "asked for the second page")
		require.NoError(t, l.Close())
		h1.SetDeadline(time.Now().Add(5 * time.Second))
		got, err := io.ReadAll(h1)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Empty(t, got)
		for {
			f, err := h2.fr.ReadFrame()
			if err != nil {
				require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
				break
			}
			_, answered := f.(*http2.MetaHeadersFrame)
			require.False(t, answered)
		}
	})
}

// A visitor over HTTP/1.1 who stops sending or taking data loses the
// connection; one who only waits for a slow answer does not.
func TestServeHTTP1DropsStalledVisitors(t *testing.T) {
	const upload = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nab"
	for _, tc := range []struct {
		name    string
		request string
		read    bool // the client takes the answer
		handler http.HandlerFunc
		page    bool // the client gets the page, however late
	}{
		{"upload read by the site", upload, true, func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }, false},
		{"upload left unread", upload, true, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "page") }, false},
		{"answer not taken", "GET / HTTP/1.1\r\nHost: a\r\n\r\n", false, func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, 1<<20)) }, false},
		{"slow answer", "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", true, slowPage, true},
		{"slow answer to an upload", "POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 2\r\n\r\nab", true, slowPage, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := stdnet.Pipe()
				defer client.Close()
				done := make(chan struct{})
				start := time.Now()
				go func() {
					serveHTTP1(context.Background(), newVisitorConn(socketConn{server}), tc.handler, func() time.Duration { return siteIdleTimeout })
					close(done)
				}()
				_, err := io.WriteString(client, tc.request)
				require.NoError(t, err)
				answer := make(chan string, 1)
				if tc.read {
					go func() {
						b, _ := io.ReadAll(client)
						answer <- string(b)
					}()
				}
				<-done
				if tc.page {
					require.True(t, strings.HasSuffix(<-answer, "\r\n\r\npage"))
					return
				}
				require.LessOrEqual(t, time.Since(start), 2*stallTimeout)
			})
		})
	}
}

// A visitor who is slow but never stops is served to the end.
func TestServeHTTP1KeepsSlowVisitors(t *testing.T) {
	serve := func(handler http.HandlerFunc) (stdnet.Conn, *deadlineConn) {
		client, server := stdnet.Pipe()
		conn := &deadlineConn{Conn: server}
		go serveHTTP1(context.Background(), newVisitorConn(socketConn{conn}), handler, func() time.Duration { return siteIdleTimeout })
		return client, conn
	}
	t.Run("upload", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, _ := serve(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				fmt.Fprintf(w, "%d bytes, %v", len(b), err)
			})
			defer client.Close()
			go func() {
				io.WriteString(client, "POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 10\r\n\r\n")
				for range 10 {
					time.Sleep(stallTimeout / 2)
					io.WriteString(client, "x")
				}
			}()
			b, err := io.ReadAll(client)
			require.NoError(t, err)
			require.True(t, strings.HasSuffix(string(b), "\r\n\r\n10 bytes, <nil>"), "%q", b)
		})
	})
	t.Run("page", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			page := make([]byte, 1<<20)
			client, conn := serve(func(w http.ResponseWriter, _ *http.Request) { w.Write(page) })
			defer client.Close()
			_, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
			require.NoError(t, err)
			got, buf := new(bytes.Buffer), make([]byte, 10<<10)
			for err == nil {
				var n int
				n, err = client.Read(buf)
				got.Write(buf[:n])
				time.Sleep(time.Second)
			}
			require.Equal(t, io.EOF, err)
			rsp, err := http.ReadResponse(bufio.NewReader(got), nil)
			require.NoError(t, err)
			body, err := io.ReadAll(rsp.Body)
			require.NoError(t, err)
			require.Len(t, body, len(page))
			// A deadline left behind would fail what crypto/tls writes on its own
			// later, such as the answer to a key update.
			require.False(t, conn.limited.Load())
		})
	})
}

type deadlineConn struct {
	stdnet.Conn
	limited atomic.Bool // by a write deadline
}

func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	c.limited.Store(!t.IsZero())
	return c.Conn.SetWriteDeadline(t)
}

func slowPage(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
	r.Body.Read(make([]byte, 1)) // past the end, which must not start the clock again
	select {
	case <-time.After(10 * stallTimeout):
		io.WriteString(w, "page")
	case <-r.Context().Done():
	}
}

// The type of a page does not depend on the HTTP version, on its length or on
// whether the page itself is asked for.
func TestMasqueradeStringNamesItsType(t *testing.T) {
	for name, page := range map[string]string{"short": "<html>", "long": "<html>" + strings.Repeat("a", 3*maxPage)} {
		addr := listenMasquerade(t, &Masquerade{Type: "string", String_: page})
		for version, ask := range map[string]func(*testing.T, string, probe) answer{
			"h1": func(t *testing.T, addr string, p probe) answer { return askHTTP1(t, addr, []string{"http/1.1"}, p) },
			"h2": askHTTP2,
			"h3": askHTTP3,
		} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				require.Equal(t, "text/html; charset=utf-8", ask(t, addr, probe{method: method, path: "/"}).kind, "%s %s %s", version, method, name)
			}
		}
	}
}

func TestPageWriterKeepsTheDateOfThePage(t *testing.T) {
	const date = "Tue, 01 Dec 2026 00:00:00 GMT"
	w := httptest.NewRecorder()
	page := &pageWriter{ResponseWriter: w}
	page.Header().Set("Date", date)
	io.WriteString(page, "page")
	page.finish()
	require.Equal(t, date, w.Header().Get("Date"))
}

// A site's WebSocket works over HTTP/1.1, in both directions.
func TestMasqueradePassesWebSockets(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if !assert.NoError(t, err) {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+r.Header.Get("Upgrade")+"\r\n\r\n")
		assert.NoError(t, err)
		_, err = io.CopyN(conn, rw, 4)
		assert.NoError(t, err)
	}))
	defer site.Close()
	conn, err := gotls.Dial("tcp", listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL}), clientTLS("http/1.1"))
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: site.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(conn)
	rsp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, rsp.StatusCode)
	_, err = io.WriteString(conn, "ping")
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(br, echo)
	require.NoError(t, err)
	require.Equal(t, "ping", string(echo))
}

// A site may close a connection just as the next request goes out on it. The
// request is sent again on a new one, whatever the visitor speaks, unless it has
// a body. With xForwarded that is so over HTTP/1.1 too: without it the visitor speaks to
// the site itself.
func TestMasqueradeAsksAgainAfterTheSiteHungUp(t *testing.T) {
	l, err := stdnet.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() { // answers once and hangs up on the second request
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				r := bufio.NewReader(conn)
				if _, err := http.ReadRequest(r); err != nil {
					return
				}
				if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nServer: site\r\nContent-Length: 4\r\n\r\npage"); err != nil {
					return
				}
				if request, err := http.ReadRequest(r); err == nil { // or it was the last one
					io.Copy(io.Discard, request.Body)
				}
			}()
		}
	}()
	overHTTP1 := func(t *testing.T, addr string, p probe) answer { return askHTTP1(t, addr, []string{"http/1.1"}, p) }
	for name, ask := range map[string]func(*testing.T, string, probe) answer{"h3": askHTTP3, "h2": askHTTP2, "http/1.1": overHTTP1} {
		t.Run(name, func(t *testing.T) {
			addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + l.Addr().String(), UrlXForwarded: true})
			for range 3 {
				got := ask(t, addr, probe{method: http.MethodGet, path: "/"})
				require.Equal(t, http.StatusOK, got.status)
				require.Equal(t, "page", got.body)
			}
			// Go's client would send a GET again, and with an empty body. The site has
			// hung up on it, so nothing is said to the visitor either.
			if name == "h2" {
				peer := dialHTTP2Peer(t, addr)
				peer.writeHeaders(1, false, ":method", "GET", ":scheme", "https", ":authority", addr, ":path", "/", "content-length", "4")
				require.NoError(t, peer.fr.WriteData(1, true, []byte("data")))
				require.Equal(t, http2.ErrCodeInternal, peer.awaitReset(1))
				return
			}
			var transport http.RoundTripper = &http.Transport{TLSClientConfig: clientTLS("http/1.1"), DisableKeepAlives: true}
			if name == "h3" {
				h3 := &http3.Transport{TLSClientConfig: clientTLS("h3")}
				defer h3.Close()
				transport = h3
			}
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr, strings.NewReader("data"))
			require.NoError(t, err)
			_, err = transport.RoundTrip(r)
			require.Error(t, err)
			if name == "h3" {
				var reset *http3.Error
				require.ErrorAs(t, err, &reset)
			}
		})
	}
}

// A site that does not say how long its page is says so nowhere, and a visitor
// over HTTP/3 must not be told that the page is empty.
func TestMasqueradeMakesUpNoLength(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).Flush()
		if r.URL.Path == "/" {
			io.WriteString(w, "page")
		}
	}))
	defer site.Close()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL})
	for _, p := range []probe{{method: http.MethodHead, path: "/"}, {method: http.MethodGet, path: "/"}, {method: http.MethodGet, path: "/empty"}} {
		for range 20 { // ReverseProxy may write the header first, or not
			got := askHTTP3(t, addr, p)
			require.Equal(t, http.StatusOK, got.status)
			require.Empty(t, got.length, "%s %s", p.method, p.path)
		}
	}
}

// What a site says nothing about is not guessed.
func TestMasqueradeGuessesNoType(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Content-Type"] = nil
		io.WriteString(w, "page")
	}))
	defer site.Close()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL, UrlXForwarded: true})
	overHTTP1 := func(t *testing.T, addr string, p probe) answer { return askHTTP1(t, addr, []string{"http/1.1"}, p) }
	for name, ask := range map[string]func(*testing.T, string, probe) answer{"h3": askHTTP3, "h2": askHTTP2, "http/1.1": overHTTP1} {
		require.Equal(t, answer{status: http.StatusOK, length: "4", body: "page"}, ask(t, addr, probe{method: http.MethodGet, path: "/"}), name)
	}
}

// A visitor who names no host must not learn the address of the site, which Go's
// client would name for him.
func TestMasqueradeNamesNoInnerHost(t *testing.T) {
	site, last := testSite(t)
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL, UrlXForwarded: true})
	for name, want := range map[string]string{"site.example": "site.example", "": "localhost"} {
		config := clientTLS("h2")
		config.ServerName = name
		conn, err := gotls.Dial("tcp", addr, config)
		require.NoError(t, err)
		defer conn.Close()
		peer, _ := newHTTP2ClientPeerOn(t, conn)
		peer.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":path", "/")
		peer.readResponse(1)
		require.Equal(t, want, last.Load().Host)

		config.NextProtos = []string{"http/1.1"}
		conn, err = gotls.Dial("tcp", addr, config)
		require.NoError(t, err)
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n")
		require.NoError(t, err)
		_, err = io.ReadAll(conn)
		require.NoError(t, err)
		require.Equal(t, want, last.Load().Host)
	}
}
