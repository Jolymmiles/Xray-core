package masque

import (
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	"log"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"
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
	}, func(_ context.Context, conn stat.Connection) {
		go func() {
			defer conn.Close()
			if sconn := conn.(*ServerConn); !sconn.Masquerade() {
				sconn.Reject(http.StatusUnauthorized, http.Header{"WWW-Authenticate": {"Basic"}})
			}
		}()
	})
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	return "127.0.0.1:" + strconv.Itoa(port)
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
	r, err := http.NewRequestWithContext(ctx, p.method, "https://"+addr+p.path, strings.NewReader(p.body))
	require.NoError(t, err)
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
	path := p.path
	if path == "" {
		path = "/"
	}
	r, err := http.NewRequest(p.method, "http://"+host+path, strings.NewReader(p.body))
	require.NoError(t, err)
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
	for name, ask := range map[string]func(*testing.T, string, probe) answer{"h3": askHTTP3, "h2": askHTTP2} {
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
		r, err := http.NewRequest(http.MethodGet, "https://"+addr+"/", nil)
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
		if err == nil {
			_, err = io.ReadAll(rsp.Body)
			rsp.Body.Close()
		}
		require.Error(t, err, "HTTP/3")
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
