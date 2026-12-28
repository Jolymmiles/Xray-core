package masque

import (
	"bufio"
	"bytes"
	"context"
	gotls "crypto/tls"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
	"github.com/xtls/xray-core/transport/internet/finalmask/proxyprotocol"
	"github.com/xtls/xray-core/transport/internet/finalmask/sudoku"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// visit runs do as the client of a new TCP connection to a listener, with a
// masquerade or without, in fake time.
func visit(t *testing.T, masquerade http.Handler, do func(t *testing.T, conn stdnet.Conn)) {
	t.Helper()
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	captureLogs(t) // the default logger would leave its goroutine in the bubble
	synctest.Test(t, func(t *testing.T) {
		client, server := stdnet.Pipe()
		l := &Listener{masquerade: masquerade, conns: make(map[net.Conn]struct{})}
		l.path, err = newPathMatcher(DefaultPath)
		require.NoError(t, err)
		l.ctx, l.cancel = context.WithCancel(context.Background())
		l.addConn = func(_ context.Context, conn stat.Connection) { // everyone is a user
			go conn.(*ServerConn).Accept()
		}
		done := make(chan struct{})
		go func() {
			l.serveHTTP2Conn(socketConn{server}, &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{http2.NextProtoTLS, "http/1.1"}})
			close(done)
		}()
		defer func() {
			client.Close()
			l.cancel()
			<-done
		}()
		do(t, client)
	})
}

// socketConn passes for a connection without a mask.
type socketConn struct {
	stdnet.Conn
}

func (socketConn) SyscallConn() (syscall.RawConn, error) { return nil, nil }

// greet begins the client's side of an HTTP/2 connection.
func greet(t *testing.T, conn io.Writer, peer *http2ClientPeer) bool {
	_, err := io.WriteString(conn, http2.ClientPreface)
	return assert.NoError(t, err) && assert.NoError(t, peer.fr.WriteSettings())
}

// visitHTTP2 opens an HTTP/2 connection with the requests given and returns the
// PINGs of the server, all of them answered, the GOAWAY and the time until the
// connection was closed, which ends with patience.
func visitHTTP2(t *testing.T, conn stdnet.Conn, patience time.Duration, request func(*http2ClientPeer)) (pings int, goAway *http2.GoAwayFrame, open time.Duration) {
	t.Helper()
	tlsConn := gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{http2.NextProtoTLS}})
	require.NoError(t, tlsConn.Handshake())
	start := time.Now()
	peer := &http2ClientPeer{t: t, conn: tlsConn, fr: http2.NewFramer(tlsConn, tlsConn)}
	peer.henc = hpack.NewEncoder(&peer.hbuf)
	asked := make(chan struct{})
	go func() { // a pipe has no buffer: write beside the read below
		defer close(asked)
		if !greet(t, tlsConn, peer) {
			return
		}
		request(peer)
	}()
	tlsConn.SetReadDeadline(start.Add(patience))
	for {
		f, err := peer.fr.ReadFrame()
		if err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				require.ErrorIs(t, err, io.EOF)
			}
			return pings, goAway, time.Since(start)
		}
		switch f := f.(type) {
		case *http2.PingFrame:
			if f.IsAck() {
				break
			}
			pings++
			<-asked
			require.NoError(t, peer.fr.WritePing(true, f.Data))
		case *http2.RSTStreamFrame:
			require.Zero(t, time.Since(start), "only a refused request is reset: %v", f)
		case *http2.GoAwayFrame:
			frame := *f
			goAway = &frame
		}
	}
}

func getPage(peer *http2ClientPeer) {
	peer.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/")
}

// The times are those of nginx 1.31.11 (client_header_timeout and
// keepalive_timeout), which never sends a PING either.
func TestMasqueradeLeavesIdleVisitorsAsNginx(t *testing.T) {
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "page") })
	for _, tc := range []struct {
		name    string
		site    http.Handler
		request func(*http2ClientPeer)
		open    time.Duration
		last    uint32
	}{
		{"nothing asked", page, func(*http2ClientPeer) {}, 60 * time.Second, 0},
		{"after a page", page, getPage, 75 * time.Second, 1},
		{"after a page, with PINGs of its own", page, func(peer *http2ClientPeer) {
			getPage(peer)
			for range 7 {
				time.Sleep(10 * time.Second)
				assert.NoError(t, peer.fr.WritePing(false, [8]byte{}))
			}
		}, 75 * time.Second, 1},
		{"after a request that is refused", page, func(peer *http2ClientPeer) {
			peer.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/", "content-length", "5")
		}, 75 * time.Second, 1},
		{"after a slow page", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(5 * time.Minute) }), getPage, 5*time.Minute + 75*time.Second, 1},
	} {
		t.Run("h2 "+tc.name, func(t *testing.T) {
			visit(t, tc.site, func(t *testing.T, conn stdnet.Conn) {
				pings, goAway, open := visitHTTP2(t, conn, 10*time.Minute, tc.request)
				require.Zero(t, pings)
				require.NotNil(t, goAway)
				require.Equal(t, http2.ErrCodeNo, goAway.ErrCode)
				require.Equal(t, tc.last, goAway.LastStreamID)
				require.Equal(t, tc.open, open)
			})
		})
	}
	for _, tc := range []struct {
		name  string
		start func(stdnet.Conn) (stdnet.Conn, error)

		settings bool
	}{
		{"no TLS", func(conn stdnet.Conn) (stdnet.Conn, error) { return conn, nil }, false},
		{"HTTP/1.1 without a request", func(conn stdnet.Conn) (stdnet.Conn, error) {
			c := gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
			return c, c.Handshake()
		}, false},
		{"HTTP/2 without a preface", func(conn stdnet.Conn) (stdnet.Conn, error) {
			c := gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{http2.NextProtoTLS}})
			return c, c.Handshake()
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			visit(t, page, func(t *testing.T, conn stdnet.Conn) {
				conn, err := tc.start(conn)
				require.NoError(t, err)
				start := time.Now()
				if tc.settings { // before the client says anything, as nginx and Caddy
					f, err := http2.NewFramer(nil, conn).ReadFrame()
					require.NoError(t, err)
					require.IsType(t, &http2.SettingsFrame{}, f)
					require.Equal(t, start, time.Now())
				}
				if tc.settings {
					fr := http2.NewFramer(nil, conn)
					f, err := fr.ReadFrame()
					require.NoError(t, err)
					require.IsType(t, &http2.WindowUpdateFrame{}, f)
					f, err = fr.ReadFrame()
					require.NoError(t, err)
					require.IsType(t, &http2.GoAwayFrame{}, f)
					require.Equal(t, http2.ErrCodeNo, f.(*http2.GoAwayFrame).ErrCode)
				}
				rest, err := io.ReadAll(conn)
				require.NoError(t, err)
				require.Empty(t, rest)
				require.Equal(t, 60*time.Second, time.Since(start))
			})
		})
	}
}

// A site that says it is Caddy leaves idle visitors as Caddy does.
func TestMasqueradeIdleTimeFollowsTheSite(t *testing.T) {
	for _, tc := range []struct {
		server string
		want   time.Duration
		reason string // in the CONNECTION_CLOSE of HTTP/3
	}{
		{"nginx/1.31.11", 75 * time.Second, "keepalive timeout"},
		{"Caddy", 5 * time.Minute, "idle timeout"},
		{"", 75 * time.Second, "keepalive timeout"},
	} {
		t.Run("server "+tc.server, func(t *testing.T) {
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.server != "" {
					w.Header().Set("Server", tc.server)
				}
			}))
			defer site.Close()
			handler, err := newMasquerade(context.Background(), &Masquerade{Type: "proxy", Url: site.URL})
			require.NoError(t, err)
			l := &Listener{masquerade: handler}
			require.Equal(t, 75*time.Second, l.idleTimeout())
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest("GET", "https://site.example/", nil))
			require.Equal(t, http.StatusOK, rec.Code)
			require.Equal(t, tc.want, l.idleTimeout())
			require.Equal(t, tc.reason, l.idleReason())
		})
	}
}

// watch returns a visitorIdle whose time can change, and when it left.
func watch(timeout time.Duration) (v *visitorIdle, limit *atomic.Int64, left chan time.Duration) {
	limit = new(atomic.Int64)
	limit.Store(int64(timeout))
	left = make(chan time.Duration, 1)
	start := time.Now()
	v = newVisitorIdle(func(bool) time.Duration { return time.Duration(limit.Load()) }, func() { left <- time.Since(start) })
	return v, limit, left
}

func TestVisitorIdle(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, v *visitorIdle, limit *atomic.Int64)
		left time.Duration // 0: never
	}{
		{"two requests at once", func(_ *testing.T, v *visitorIdle, _ *atomic.Int64) {
			time.Sleep(50 * time.Second)
			v.begin()
			v.begin()
			time.Sleep(time.Hour)
			v.end()
			time.Sleep(time.Hour)
			v.end()
		}, 2*time.Hour + 125*time.Second},
		// Another visitor's answer tells what the site is while this one waits.
		{"the site turns out to be Caddy", func(_ *testing.T, _ *visitorIdle, limit *atomic.Int64) {
			time.Sleep(time.Second)
			limit.Store(int64(caddyIdleTimeout))
		}, caddyIdleTimeout},
		{"the site is Caddy no more", func(_ *testing.T, v *visitorIdle, limit *atomic.Int64) {
			limit.Store(int64(caddyIdleTimeout))
			v.begin()
			v.end()
			time.Sleep(time.Second)
			limit.Store(int64(siteIdleTimeout))
		}, siteIdleTimeout},
		{"closed before its last request has ended", func(t *testing.T, v *visitorIdle, _ *atomic.Int64) {
			v.begin()
			v.stop()
			v.end()
			require.False(t, v.timer.Stop(), "a timer holds the closed connection")
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v, limit, left := watch(siteIdleTimeout)
				tc.do(t, v, limit)
				select {
				case at := <-left:
					require.Equal(t, tc.left, at)
					require.False(t, v.begin(), "a request is answered on a connection that is being closed")
				case <-time.After(24 * time.Hour):
					require.Zero(t, tc.left)
				}
			})
		})
	}
}

// A request that arrives while the server says goodbye is not answered: the
// GOAWAY does not count it, so the client asks again elsewhere.
func TestMasqueradeAnswersNothingAfterGoodbye(t *testing.T) {
	var asked atomic.Int32
	site := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) })
	visit(t, site, func(t *testing.T, conn stdnet.Conn) {
		tlsConn := gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{http2.NextProtoTLS}})
		require.NoError(t, tlsConn.Handshake())
		peer := &http2ClientPeer{t: t, conn: tlsConn, fr: http2.NewFramer(tlsConn, tlsConn)}
		peer.henc = hpack.NewEncoder(&peer.hbuf)
		greeted := make(chan bool, 1)
		go func() { greeted <- greet(t, tlsConn, peer) }()
		for range 3 { // SETTINGS, WINDOW_UPDATE and the acknowledgement
			_, err := peer.fr.ReadFrame()
			require.NoError(t, err)
		}
		require.True(t, <-greeted)
		time.Sleep(firstRequestTimeout + time.Second) // the GOAWAY waits to be read
		getPage(peer)
		synctest.Wait()
		f, err := peer.fr.ReadFrame()
		require.NoError(t, err)
		require.IsType(t, &http2.GoAwayFrame{}, f)
		require.Zero(t, f.(*http2.GoAwayFrame).LastStreamID)
		_, err = peer.fr.ReadFrame()
		require.ErrorIs(t, err, io.EOF)
		require.Zero(t, asked.Load())
	})
}

// The listener watches the requests of an HTTP/3 connection, and stops for good
// once one has opened a tunnel.
func TestListenerWatchesHTTP3Visitors(t *testing.T) {
	look := func(v *visitorIdle) (streams int, over bool) {
		v.mu.Lock()
		defer v.mu.Unlock()
		return v.streams, v.over
	}
	watched := make(chan *visitorIdle, 1)
	_, addr := listenMasque(t, &Masquerade{Type: "string", String_: "page"}, func(_ context.Context, conn stat.Connection) {
		c := conn.(*ServerConn)
		v := c.Request().Context().Value(visitorIdleKey{}).(*visitorIdle)
		streams, over := look(v)
		assert.Equal(t, 1, streams)
		assert.False(t, over)
		go func() {
			defer c.Close()
			if c.Request().Header.Get("Authorization") == "" {
				c.Masquerade()
			} else if tunnel, err := c.Accept(); assert.NoError(t, err) {
				tunnel.Close()
			}
			watched <- v
		}()
	})
	transport := &http3.Transport{TLSClientConfig: clientTLS("h3"), EnableDatagrams: true, QUICConfig: &quic.Config{EnableDatagrams: true}}
	defer transport.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var visitor *visitorIdle
	for _, user := range []bool{false, true} {
		r, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+addr+"/.well-known/masque/ip/*/*/", nil)
		require.NoError(t, err)
		r.Proto = "connect-ip"
		r.Header.Set("Capsule-Protocol", "?1")
		if user {
			r.Header.Set("Authorization", "Basic YTpi")
		}
		rsp, err := transport.RoundTrip(r)
		require.NoError(t, err)
		rsp.Body.Close()
		var v *visitorIdle
		select {
		case v = <-watched:
		case <-ctx.Done():
			require.Fail(t, "the server did not take the request")
		}
		require.Eventually(t, func() bool {
			streams, over := look(v)
			return streams == 0 && over == user
		}, 5*time.Second, time.Millisecond)
		if visitor == nil {
			visitor = v
		}
		require.Same(t, visitor, v)
		require.Equal(t, !user, v.timer.Stop(), "the time runs for visitors only")
	}
}

// http3Stream is the server's side of an HTTP/3 request in a bubble: the visitor
// sends one byte, and takes what take allows a second.
type http3Visitor struct {
	header   http.Header
	take     int
	taken    int
	status   int
	sent     bool
	deadline struct{ read, write time.Time }
}

func (v *http3Visitor) Header() http.Header { return v.header }

func (v *http3Visitor) WriteHeader(s int) { v.status = s }

func (v *http3Visitor) SetReadDeadline(t time.Time) error {
	v.deadline.read = t
	return nil
}

func (v *http3Visitor) SetWriteDeadline(t time.Time) error {
	v.deadline.write = t
	return nil
}

func (v *http3Visitor) Read(p []byte) (int, error) {
	if !v.sent {
		v.sent = true
		return copy(p, "x"), nil
	}
	if v.deadline.read.IsZero() {
		time.Sleep(24 * time.Hour)
	}
	time.Sleep(time.Until(v.deadline.read))
	return 0, os.ErrDeadlineExceeded
}

func (v *http3Visitor) Close() error { return nil }

func (v *http3Visitor) Write(p []byte) (n int, err error) {
	for start := time.Now(); n < len(p); {
		if time.Since(start) > 24*time.Hour {
			return n, errors.New("nobody ends this write")
		}
		if !v.deadline.write.IsZero() && !time.Now().Before(v.deadline.write) {
			return n, os.ErrDeadlineExceeded
		}
		time.Sleep(time.Second)
		n += min(v.take, len(p)-n)
		v.taken += min(v.take, len(p)-n)
	}
	return n, nil
}

// Over HTTP/3 as well a visitor may be slow, but not stop. nginx and Caddy end
// such a stream after 60 s too.
func TestMasqueradeEndsStalledHTTP3Streams(t *testing.T) {
	const page = 100000
	for _, tc := range []struct {
		name   string
		method string
		take   int
		serve  http.HandlerFunc
		ended  bool // with a reset
		after  time.Duration
	}{
		{"stopped upload", http.MethodPost, page, func(w http.ResponseWriter, r *http.Request) {
			_, err := io.Copy(io.Discard, r.Body)
			assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
			w.WriteHeader(http.StatusBadGateway)
		}, true, stallTimeout},
		{"unread answer", http.MethodGet, 0, func(w http.ResponseWriter, _ *http.Request) {
			if _, err := w.Write(make([]byte, page)); err != nil {
				panic(http.ErrAbortHandler)
			}
		}, true, stallTimeout},
		{"slow reader", http.MethodGet, 100, func(w http.ResponseWriter, _ *http.Request) {
			n, err := w.Write(make([]byte, page))
			assert.NoError(t, err)
			assert.Equal(t, page, n)
		}, false, page / 100 * time.Second},
		{"slow site", http.MethodGet, page, func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte("a"))
			time.Sleep(time.Hour)
			_, err := w.Write([]byte("b"))
			assert.NoError(t, err)
		}, false, time.Hour + 2*time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				visitor := &http3Visitor{header: make(http.Header), take: tc.take}
				r := httptest.NewRequest(tc.method, "https://site.example/", nil)
				r.ProtoMajor = 3
				if tc.method == http.MethodPost {
					r.Body = visitor
				}
				start := time.Now()
				serve := func() { limitHTTP3(tc.serve).ServeHTTP(visitor, r) }
				if tc.ended {
					require.PanicsWithValue(t, http.ErrAbortHandler, serve)
					require.Zero(t, visitor.status)
				} else {
					serve()
				}
				require.Equal(t, tc.after, time.Since(start))
			})
		})
	}
}

// What is read after an upload was given up ends at once: the site's client may
// begin another read only then.
func TestAbortedUploadStaysAborted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		visitor := &http3Visitor{sent: true}
		body := &timedBody{ReadCloser: visitor, conn: http.NewResponseController(visitor)}
		body.abort()
		start := time.Now()
		_, err := body.Read(make([]byte, 1))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Zero(t, time.Since(start))
	})
}

// The first answer of a connection can be the one that tells what the site is.
func TestIdleTimeAfterTheFirstAnswer(t *testing.T) {
	for _, version := range []string{"http/1.1", http2.NextProtoTLS} {
		t.Run(version, func(t *testing.T) {
			site := new(webSite)
			site.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				site.learn(http.Header{"Server": {"Caddy"}})
				io.WriteString(w, "page")
			})
			visit(t, site, func(t *testing.T, conn stdnet.Conn) {
				if version == http2.NextProtoTLS {
					_, _, open := visitHTTP2(t, conn, 10*time.Minute, getPage)
					require.Equal(t, caddyIdleTimeout, open)
					return
				}
				tlsConn := gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{version}})
				_, err := io.WriteString(tlsConn, "GET / HTTP/1.1\r\nHost: site.example\r\n\r\n")
				require.NoError(t, err)
				start := time.Now()
				answer, err := io.ReadAll(tlsConn)
				require.NoError(t, err)
				require.Contains(t, string(answer), "page")
				require.Equal(t, caddyIdleTimeout, time.Since(start))
			})
		})
	}
}

// A page set in the config can also say that it comes from Caddy.
func TestMasqueradeStringNamesItsServer(t *testing.T) {
	for server, want := range map[string]time.Duration{"Caddy": caddyIdleTimeout, "nginx": siteIdleTimeout} {
		handler, err := newMasquerade(context.Background(), &Masquerade{Type: "String", String_: "page", StringHeaders: map[string]string{"server": server}})
		require.NoError(t, err)
		require.Equal(t, want, (&Listener{masquerade: handler}).idleTimeout())
	}
}

// A visitor who takes a little all the time is served, however long it takes.
func TestMasqueradeServesSlowReaders(t *testing.T) {
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, 40000)) })
	for _, version := range []string{"http/1.1", http2.NextProtoTLS} {
		t.Run(version, func(t *testing.T) {
			visit(t, page, func(t *testing.T, conn stdnet.Conn) {
				slow := &slowConn{Conn: conn}
				tlsConn := gotls.Client(slow, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{version}})
				require.NoError(t, tlsConn.Handshake())
				slow.pause = time.Second
				start := time.Now()
				got := 0
				if version == http2.NextProtoTLS {
					peer := &http2ClientPeer{t: t, conn: tlsConn, fr: http2.NewFramer(tlsConn, tlsConn)}
					peer.henc = hpack.NewEncoder(&peer.hbuf)
					go func() {
						if greet(t, tlsConn, peer) {
							getPage(peer)
						}
					}()
					for ended := false; !ended; {
						f, err := peer.fr.ReadFrame()
						require.NoError(t, err, "after %d bytes and %v", got, time.Since(start))
						if f, ok := f.(*http2.DataFrame); ok {
							got += len(f.Data())
							ended = f.StreamEnded()
						}
					}
				} else {
					_, err := io.WriteString(tlsConn, "GET / HTTP/1.1\r\nHost: site.example\r\nConnection: close\r\n\r\n")
					require.NoError(t, err)
					rsp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
					require.NoError(t, err)
					b, err := io.ReadAll(rsp.Body)
					require.NoError(t, err, "after %d bytes and %v", len(b), time.Since(start))
					got = len(b)
				}
				require.Equal(t, 40000, got)
				require.Greater(t, time.Since(start), 4*stallTimeout)
			})
		})
	}
}

// A user who takes nothing for a while, on a train for instance, keeps the tunnel.
func TestMasqueTunnelHasNoWriteLimit(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	synctest.Test(t, func(t *testing.T) {
		client, server := stdnet.Pipe()
		defer client.Close()
		conn := newVisitorConn(socketConn{server})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		tlsConn, tlsServer := gotls.Client(client, clientTLS(http2.NextProtoTLS)), gotls.Server(conn, &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{http2.NextProtoTLS}})
		go tlsServer.Handshake()
		require.NoError(t, tlsConn.Handshake())
		open := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		})
		go serveHTTP2(ctx, tlsServer, open, func() time.Duration { return siteIdleTimeout })
		peer := &http2ClientPeer{t: t, conn: tlsConn, fr: http2.NewFramer(tlsConn, tlsConn)}
		peer.henc = hpack.NewEncoder(&peer.hbuf)
		go func() {
			if greet(t, tlsConn, peer) {
				peer.writeConnect(1)
			}
		}()
		for {
			f, err := peer.fr.ReadFrame()
			require.NoError(t, err)
			if _, ok := f.(*http2.HeadersFrame); ok {
				break
			}
		}
		synctest.Wait()
		require.True(t, conn.user.Load())
	})
	synctest.Test(t, func(t *testing.T) {
		client, server := stdnet.Pipe()
		conn := newVisitorConn(socketConn{server})
		conn.open()
		time.AfterFunc(10*stallTimeout, func() { client.Read(make([]byte, 1)) })
		_, err := conn.Write([]byte("x"))
		require.NoError(t, err)
	})
}

// slowConn reads 128 bytes at a time.
type slowConn struct {
	stdnet.Conn
	pause time.Duration
}

func (c *slowConn) Read(p []byte) (int, error) {
	time.Sleep(c.pause)
	return c.Conn.Read(p[:min(len(p), 128)])
}

// Closing a TLS connection has its own, shorter deadline for the last alert.
func TestVisitorConnKeepsDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := stdnet.Pipe()
		defer client.Close()
		conn := newVisitorConn(socketConn{server})
		start := time.Now()
		conn.SetWriteDeadline(start.Add(5 * time.Second))
		_, err := conn.Write([]byte("x"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, 5*time.Second, time.Since(start))
		conn.SetWriteDeadline(time.Time{})
		_, err = conn.Write([]byte("x"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, 5*time.Second+stallTimeout, time.Since(start))
		start = time.Now()
		conn.SetWriteDeadline(start.Add(10 * stallTimeout))
		_, err = conn.Write([]byte("x"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, stallTimeout, time.Since(start), "a later deadline lifted the limit")

		start = time.Now()
		conn.SetDeadline(start.Add(time.Second))
		_, err = conn.Read(make([]byte, 1))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, time.Second, time.Since(start))
		conn.SetDeadline(time.Time{})

		// While a write is at work, a deadline from above cannot lift the limit.
		start = time.Now()
		time.AfterFunc(time.Second, func() { conn.SetDeadline(time.Time{}) })
		_, err = conn.Write([]byte("x"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, stallTimeout, time.Since(start))
		start = time.Now()
		time.AfterFunc(time.Second, func() { conn.SetDeadline(time.Now()) })
		_, err = conn.Write([]byte("x"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, time.Second, time.Since(start))
	})
}

// A write that was waiting when the visitor turned out to be a user goes on.
func TestVisitorConnLetsUsersWait(t *testing.T) {
	for _, masked := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			client, server := stdnet.Pipe()
			conn := newVisitorConn(server)
			if !masked {
				conn = newVisitorConn(socketConn{server})
			}
			time.AfterFunc(time.Second, conn.open)
			time.AfterFunc(10*stallTimeout, func() { io.ReadFull(client, make([]byte, 2)) })
			n, err := conn.Write([]byte("xy"))
			require.NoError(t, err)
			require.Equal(t, 2, n)
		})
	}
}

// A mask that sends a part of a write, and does not say so when a deadline cuts
// it, gets each write once.
func TestVisitorConnRepeatsNothingOverMasks(t *testing.T) {
	const record = "\x16\x03\x03\x00\x06abcdef"
	masks := map[string]func(t *testing.T, server, client stdnet.Conn) (stdnet.Conn, stdnet.Conn){
		"sudoku": func(t *testing.T, server, client stdnet.Conn) (stdnet.Conn, stdnet.Conn) {
			mask := &sudoku.Config{Password: "test", Ascii: "prefer_ascii"}
			maskedServer, err := mask.WrapConnServer(t.Context(), server)
			require.NoError(t, err)
			maskedClient, err := mask.WrapConnClient(t.Context(), client, nil, nil)
			require.NoError(t, err)
			return maskedServer, maskedClient
		},
		"fragment": func(t *testing.T, server, client stdnet.Conn) (stdnet.Conn, stdnet.Conn) {
			mask := &fragment.Config{PacketsTo: 1, LengthsMin: []int64{3}, LengthsMax: []int64{3}, DelaysMin: []int64{0}, DelaysMax: []int64{0}}
			masked, err := mask.WrapConnServer(t.Context(), server)
			require.NoError(t, err)
			return masked, client
		},
	}
	masks["PROXY header inside sudoku"] = func(t *testing.T, server, client stdnet.Conn) (stdnet.Conn, stdnet.Conn) {
		mask := &sudoku.Config{Password: "test", Ascii: "prefer_ascii"}
		listener, err := internet.NewFinalMask([]internet.TCPMask{&proxyprotocol.Config{}, mask}, nil, nil).WrapTCPListener(t.Context(), &oneConnListener{conn: &notifyConn{Conn: server, closed: make(chan struct{})}})
		require.NoError(t, err)
		masked, err := listener.Accept()
		require.NoError(t, err)
		maskedClient, err := mask.WrapConnClient(t.Context(), client, nil, nil)
		require.NoError(t, err)
		go io.WriteString(maskedClient, "PROXY TCP4 198.51.100.7 203.0.113.1 12345 443\r\n") // read or not
		return masked, maskedClient
	}
	for name, wrap := range masks {
		for _, pause := range []time.Duration{stallStep + 2*time.Second, stallTimeout - time.Second} {
			t.Run(fmt.Sprint(name, pause), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					pipe, server := stdnet.Pipe()
					masked, client := wrap(t, server, &pausingConn{Conn: pipe, pause: pause})
					written := make(chan error, 1)
					go func() {
						_, err := newVisitorConn(masked).Write([]byte(record))
						written <- err
						server.Close()
					}()
					got, err := io.ReadAll(client)
					require.NoError(t, err)
					require.NoError(t, <-written)
					if name == "fragment" { // two records
						require.Len(t, got, len(record)+5)
					} else {
						require.Equal(t, record, string(got))
					}
				})
			})
		}
	}
	synctest.Test(t, func(t *testing.T) { // and the limit
		client, server := stdnet.Pipe()
		defer client.Close()
		start := time.Now()
		_, err := newVisitorConn(server).Write([]byte("x"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, stallTimeout, time.Since(start))
	})
}

// pausingConn stops once for a while after the first four bytes.
type pausingConn struct {
	stdnet.Conn
	pause time.Duration
	reads int
}

func (c *pausingConn) Read(p []byte) (int, error) {
	c.reads++
	switch c.reads {
	case 1:
		p = p[:min(len(p), 4)]
	case 2:
		time.Sleep(c.pause)
	}
	return c.Conn.Read(p)
}

// The time runs from the last byte that the visitor took.
func TestVisitorConnCountsFromTheLastByte(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := stdnet.Pipe()
		defer client.Close()
		start := time.Now()
		time.AfterFunc(time.Second, func() { client.Read(make([]byte, 1)) })
		n, err := newVisitorConn(socketConn{server}).Write(make([]byte, 100))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, 1, n)
		require.GreaterOrEqual(t, time.Since(start), time.Second+stallTimeout)
		require.LessOrEqual(t, time.Since(start), time.Second+stallTimeout+stallStep)
	})
}

// Under TLS visitorConn changes nothing of what a probe gets.
func TestVisitorConnAnswersProbesLikeStock(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	var hello bytes.Buffer
	gotls.Client(recordConn{w: &hello}, clientTLS("foo")).Handshake()
	for name, probe := range map[string][]byte{
		"plaintext":              []byte("GET / HTTP/1.1\r\nHost: site.example\r\n\r\n"),
		"garbage":                bytes.Repeat([]byte{0xff}, 64),
		"truncated ClientHello":  hello.Bytes()[:hello.Len()/2],
		"ALPN that nobody knows": hello.Bytes(),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ask := func(wrap func(stdnet.Conn) stdnet.Conn, leave bool) (string, time.Duration) {
					client, server := stdnet.Pipe()
					defer client.Close()
					start := time.Now()
					done := make(chan struct{})
					go func() {
						defer close(done)
						ctx, cancel := context.WithTimeout(context.Background(), firstRequestTimeout)
						defer cancel()
						conn := gotls.Server(wrap(server), &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{http2.NextProtoTLS, "http/1.1"}})
						conn.HandshakeContext(ctx)
						conn.Close()
					}()
					if leave { // in the middle of the probe
						_, err := client.Write(probe[:4])
						require.NoError(t, err)
						client.Close()
						<-done
						return "", time.Since(start)
					}
					go client.Write(probe) // the server need not take all of it
					answer, err := io.ReadAll(client)
					require.NoError(t, err)
					return string(answer), time.Since(start)
				}
				for _, leave := range []bool{false, true} {
					want, after := ask(func(conn stdnet.Conn) stdnet.Conn { return conn }, leave)
					got, at := ask(func(conn stdnet.Conn) stdnet.Conn { return newVisitorConn(socketConn{conn}) }, leave)
					require.Equal(t, want, got)
					require.Equal(t, after, at)
				}
			})
		})
	}
}

// recordConn keeps what is written and answers nothing.
type recordConn struct {
	stdnet.Conn
	w io.Writer
}

func (c recordConn) Read([]byte) (int, error)       { return 0, io.EOF }
func (c recordConn) Write(p []byte) (int, error)    { return c.w.Write(p) }
func (recordConn) Close() error                     { return nil }
func (recordConn) SetWriteDeadline(time.Time) error { return nil }

// Another visitor's answer can tell what the site is while a connection waits.
func TestSiteTurnsOutToBeCaddy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		known bool // from the start
		greet bool
		after time.Duration
	}{
		{"before the preface", false, false, caddyPrefaceTimeout},
		{"before the first request", false, true, caddyIdleTimeout},
		{"earlier", true, true, caddyIdleTimeout + 5*time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := &webSite{Handler: http.NotFoundHandler()}
			site.caddy.Store(tc.known)
			visit(t, site, func(t *testing.T, conn stdnet.Conn) {
				tlsConn := gotls.Client(conn, clientTLS(http2.NextProtoTLS))
				require.NoError(t, tlsConn.Handshake())
				peer := &http2ClientPeer{t: t, conn: tlsConn, fr: http2.NewFramer(tlsConn, tlsConn)}
				if tc.greet {
					go func() {
						if tc.known { // Caddy's time runs from the preface
							time.Sleep(5 * time.Second)
						}
						greet(t, tlsConn, peer)
					}()
				}
				start := time.Now()
				time.AfterFunc(time.Second, func() { site.learn(http.Header{"Server": {"Caddy"}}) })
				goAway, windows, settings := false, 0, 0
				var err error
				for err == nil {
					var f http2.Frame
					f, err = peer.fr.ReadFrame()
					switch f.(type) {
					case *http2.GoAwayFrame:
						goAway = true
					case *http2.WindowUpdateFrame:
						windows++
					case *http2.SettingsFrame:
						if !f.(*http2.SettingsFrame).IsAck() {
							settings++
						}
					}
				}
				require.ErrorIs(t, err, io.EOF)
				require.Equal(t, 1, settings)
				require.Equal(t, tc.greet, goAway)
				require.Equal(t, 1, windows)
				require.InDelta(t, tc.after.Seconds(), time.Since(start).Seconds(), 1)
			})
		})
	}
}

// Caddy gives a visitor 10 s for the preface and then leaves without a GOAWAY.
func TestCaddySiteWaitsBrieflyForThePreface(t *testing.T) {
	site := &webSite{Handler: http.NotFoundHandler()}
	site.caddy.Store(true)
	for _, said := range []string{"", http2.ClientPreface[:10], "GET / HTTP/1.1\r\nHost: a\r\n\r\n"} {
		t.Run(fmt.Sprintf("%d bytes of it", len(said)), func(t *testing.T) {
			visit(t, site, func(t *testing.T, conn stdnet.Conn) {
				tlsConn := gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{http2.NextProtoTLS}})
				require.NoError(t, tlsConn.Handshake())
				start := time.Now()
				fr := http2.NewFramer(nil, tlsConn)
				f, err := fr.ReadFrame()
				require.NoError(t, err)
				require.IsType(t, &http2.SettingsFrame{}, f)
				io.WriteString(tlsConn, said)
				_, err = fr.ReadFrame()
				require.ErrorIs(t, err, io.EOF)
				if len(said) >= len(http2.ClientPreface) { // and wrong
					require.Zero(t, time.Since(start))
				} else {
					require.Equal(t, 10*time.Second, time.Since(start))
				}
			})
		})
	}
}

// An upload may be slow, but not stop, whatever the site thinks of it.
func TestMasqueradeResetsStuckUploads(t *testing.T) {
	const pause = stallTimeout - time.Second
	var answered chan error // made in the bubble
	site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body)
		answered <- err
		w.WriteHeader(http.StatusBadGateway)
	})
	visit(t, site, func(t *testing.T, conn stdnet.Conn) {
		answered = make(chan error, 1)
		tlsConn := gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{http2.NextProtoTLS}})
		require.NoError(t, tlsConn.Handshake())
		peer := &http2ClientPeer{t: t, conn: tlsConn, fr: http2.NewFramer(tlsConn, tlsConn)}
		peer.henc = hpack.NewEncoder(&peer.hbuf)
		start := time.Now()
		go func() {
			if !greet(t, tlsConn, peer) {
				return
			}
			peer.writeHeaders(1, false, ":method", "POST", ":scheme", "https", ":authority", "site.example", ":path", "/")
			for range 3 {
				time.Sleep(pause)
				assert.NoError(t, peer.fr.WriteData(1, false, []byte("x")))
			}
		}()
		tlsConn.SetReadDeadline(start.Add(10 * time.Minute))
		for {
			f, err := peer.fr.ReadFrame()
			require.NoError(t, err)
			require.NotEqual(t, http2.FrameHeaders, f.Header().Type)
			if f, ok := f.(*http2.RSTStreamFrame); ok {
				require.Equal(t, http2.ErrCodeProtocol, f.ErrCode)
				break
			}
		}
		require.Equal(t, 3*pause+stallTimeout, time.Since(start))
		require.Error(t, <-answered)
	})
}

// What ends the whole connection is named in a GOAWAY, as nginx and net/http do.
func TestMasqueradeNamesConnectionErrors(t *testing.T) {
	hello := http2.ClientPreface + "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
	for _, tc := range []struct {
		name string
		sent string
		code http2.ErrCode
	}{
		{"wrong preface", "GET / HTTP/1.1\r\nHost: site.example\r\n\r\n", http2.ErrCodeProtocol},
		{"DATA on stream 0", hello + "\x00\x00\x01\x00\x00\x00\x00\x00\x00x", http2.ErrCodeProtocol},
		{"DATA on an idle stream", hello + "\x00\x00\x01\x00\x00\x00\x00\x00\x05x", http2.ErrCodeProtocol},
		{"window beyond the limit", hello + "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\xff\xff", http2.ErrCodeFlowControl},
		{"frame beyond the limit", hello + "\x00\x40\x01\x00\x00\x00\x00\x00\x01", http2.ErrCodeFrameSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			visit(t, http.NotFoundHandler(), func(t *testing.T, conn stdnet.Conn) {
				tlsConn := gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{http2.NextProtoTLS}})
				require.NoError(t, tlsConn.Handshake())
				go io.WriteString(tlsConn, tc.sent)
				tlsConn.SetReadDeadline(time.Now().Add(time.Second))
				fr := http2.NewFramer(nil, tlsConn)
				for {
					f, err := fr.ReadFrame()
					require.NoError(t, err)
					if f, ok := f.(*http2.GoAwayFrame); ok {
						require.Equal(t, tc.code, f.ErrCode)
						break
					}
				}
				_, err := fr.ReadFrame()
				require.ErrorIs(t, err, io.EOF)
			})
		})
	}
}

// A visitor who asks for much and reads nothing from the TCP connection loses it,
// even if frames keep coming.
func TestMasqueradeDropsVisitorsWhoStopReading(t *testing.T) {
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, 1<<20)) })
	visit(t, page, func(t *testing.T, conn stdnet.Conn) {
		tlsConn := gotls.Client(conn, &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{http2.NextProtoTLS}})
		require.NoError(t, tlsConn.Handshake())
		peer := &http2ClientPeer{t: t, conn: tlsConn, fr: http2.NewFramer(tlsConn, tlsConn)}
		peer.henc = hpack.NewEncoder(&peer.hbuf)
		asked := make(chan struct{})
		go func() {
			defer close(asked)
			if greet(t, tlsConn, peer) {
				getPage(peer)
			}
		}()
		for {
			f, err := peer.fr.ReadFrame()
			require.NoError(t, err)
			if _, ok := f.(*http2.HeadersFrame); ok {
				break
			}
		}
		<-asked
		start := time.Now()
		var err error
		for err == nil && time.Since(start) < 10*time.Minute {
			time.Sleep(time.Second)
			err = peer.fr.WriteWindowUpdate(0, 1)
		}
		require.Error(t, err)
		require.LessOrEqual(t, time.Since(start), stallTimeout+5*time.Second)
	})
}

// A user's tunnel, and every connection to a listener without a masquerade, is
// kept alive as upstream does it.
func TestMasqueTunnelIsKeptAlive(t *testing.T) {
	tunnel := func(peer *http2ClientPeer) { peer.writeConnect(1) }
	for _, tc := range []struct {
		name    string
		site    http.Handler
		request func(*http2ClientPeer)
	}{
		{"tunnel beside a masquerade", http.NotFoundHandler(), tunnel},
		{"tunnel", nil, tunnel},
		{"tunnel that was closed", http.NotFoundHandler(), func(peer *http2ClientPeer) {
			tunnel(peer)
			time.Sleep(time.Second)
			assert.NoError(t, peer.fr.WriteRSTStream(1, http2.ErrCodeCancel))
		}},
		{"no masquerade", nil, getPage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			visit(t, tc.site, func(t *testing.T, conn stdnet.Conn) {
				pings, goAway, open := visitHTTP2(t, conn, 5*time.Minute, tc.request)
				require.GreaterOrEqual(t, pings, 10)
				require.Nil(t, goAway)
				require.Equal(t, 5*time.Minute, open)
			})
		})
	}
}

// Caddy names itself in its own answers, and in Via if it has them from another
// server, whose name is then in Server.
func TestSiteIsLearnedFromItsHeaders(t *testing.T) {
	site := &webSite{}
	for _, tt := range []struct {
		name  string
		value string
		caddy bool
	}{
		{"X-Other", "1", false},
		{"Server", "Caddy", true},
		{"X-Other", "1", true}, // an answer without a name undoes nothing
		{"Server", "nginx", false},
		{"Via", "1.1 Caddy", true},
		{"Server", "nginx", false},
	} {
		header := http.Header{tt.name: {tt.value}}
		site.learn(header)
		require.Equal(t, tt.caddy, site.caddy.Load(), "%v", header)
	}
	site.learn(http.Header{"Server": {"gunicorn"}, "Via": {"1.0 other", "2.0 Caddy"}})
	require.True(t, site.caddy.Load())
}
