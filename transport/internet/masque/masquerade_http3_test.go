package masque

import (
	"context"
	gotls "crypto/tls"
	"io"
	"log"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/testutils/simnet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
)

// visitHTTP3 is visit for a listener that answers over HTTP/3, on a simulated
// network. The client's PINGs keep its connection open; window is what it takes
// of a stream before it has read it.
func visitHTTP3(t *testing.T, masquerade http.Handler, window uint64, do func(t *testing.T, conn *quic.Conn, client *http3.ClientConn)) {
	t.Helper()
	visitHTTP3With(t, masquerade, window, &internet.QuicParams{}, do)
}

func visitHTTP3With(t *testing.T, masquerade http.Handler, window uint64, params *internet.QuicParams, do func(t *testing.T, conn *quic.Conn, client *http3.ClientConn)) {
	t.Helper()
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		// A bubble starts in the year 2000, and Brutal cannot count seconds
		// from before the start of the process.
		time.Sleep(100 * 365 * 24 * time.Hour)
		network := &simnet.Simnet{Router: &simnet.PerfectRouter{}}
		link := simnet.NodeBiDiLinkSettings{Latency: 10 * time.Millisecond}
		server, visitor := &stdnet.UDPAddr{IP: stdnet.IPv4(1, 0, 0, 1), Port: 443}, &stdnet.UDPAddr{IP: stdnet.IPv4(1, 0, 0, 2), Port: 1}
		l := &Listener{masquerade: masquerade, conns: make(map[net.Conn]struct{}), pktConn: network.NewEndpoint(server, link)}
		visitorConn := network.NewEndpoint(visitor, link)
		require.NoError(t, network.Start())
		defer network.Close()
		l.path, err = newPathMatcher(DefaultPath)
		require.NoError(t, err)
		l.ctx, l.cancel = context.WithCancel(context.Background())
		defer l.Close()
		l.addConn = func(_ context.Context, conn stat.Connection) { // everyone is a user, or says he is none
			go func() {
				conn := conn.(*ServerConn)
				if conn.Request().Header.Get("Authorization") == "none" {
					defer conn.Close()
					assert.True(t, conn.Masquerade())
					return
				}
				_, err := conn.Accept()
				assert.NoError(t, err)
			}()
		}
		require.NoError(t, l.serveHTTP3(&gotls.Config{Certificates: []gotls.Certificate{pair}}, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second}, params))

		transport := &quic.Transport{Conn: visitorConn}
		defer transport.Close()
		conn, err := transport.Dial(t.Context(), server, clientTLS(http3.NextProtoH3), &quic.Config{
			EnableDatagrams: true, KeepAlivePeriod: 10 * time.Second, InitialStreamReceiveWindow: window, MaxStreamReceiveWindow: window,
		})
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		do(t, conn, (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn))
	})
}

func tunnelRequest(t *testing.T) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodConnect, "https://site.example"+DefaultPath, nil)
	require.NoError(t, err)
	r.Proto = "connect-ip"
	r.Header.Set("Capsule-Protocol", "?1")
	return r
}

func askSlowly(t *testing.T, client *http3.ClientConn, method, body string) *http3.RequestStream {
	t.Helper()
	stream, err := client.OpenRequestStream(t.Context())
	require.NoError(t, err)
	r := httptest.NewRequest(method, "https://site.example/", nil)
	if method == http.MethodConnect { // a tunnel that is refused
		r = tunnelRequest(t)
		r.Header.Set("Authorization", "none")
	}
	require.NoError(t, stream.SendRequestHeader(r))
	if body == "" {
		require.NoError(t, stream.Close())
	} else {
		_, err = io.WriteString(stream, body)
		require.NoError(t, err)
	}
	return stream
}

// A stream that has stopped is reset after 60 s, whatever it was that the
// visitor does not take, and the others go on.
func TestMasqueradeResetsStalledHTTP3Streams(t *testing.T) {
	long := strings.Repeat("a", 30000)
	for _, tc := range []struct {
		name   string
		method string
		body   string
		serve  http.HandlerFunc
		code   http3.ErrCode
	}{
		{"upload", "REPORT", "a", func(w http.ResponseWriter, r *http.Request) {
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				w.WriteHeader(http.StatusBadGateway)
			}
		}, http3.ErrCodeGeneralProtocolError},
		{"answer", http.MethodGet, "", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, long) }, http3.ErrCodeInternalError},
		{"headers of an answer to HEAD", http.MethodHead, "", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Pad", long)
			w.WriteHeader(http.StatusOK) // as pageWriter
		}, http3.ErrCodeInternalError},
		{"headers that are flushed", http.MethodGet, "", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Pad", long)
			w.(http.Flusher).Flush()
			io.WriteString(w, "page")
		}, http3.ErrCodeInternalError},
		{"headers of a stream whose site says nothing more", http.MethodGet, "", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Pad", long)
			w.(http.Flusher).Flush() // the proxy does not learn whether it worked
			select {
			case <-r.Context().Done():
			case <-time.After(10 * stallTimeout):
			}
		}, http3.ErrCodeInternalError},
		{"answer to a refused tunnel", http.MethodConnect, "a", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, long) }, http3.ErrCodeInternalError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Other") == "" {
					tc.serve(w, r)
				}
			})
			var served chan struct{}
			limited := limitHTTP3(site)
			watched := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Other") == "" {
					defer close(served)
				}
				limited.ServeHTTP(w, r)
			})
			visitHTTP3(t, watched, 1024, func(t *testing.T, _ *quic.Conn, client *http3.ClientConn) {
				served = make(chan struct{})
				start := time.Now()
				stream := askSlowly(t, client, tc.method, tc.body)
				select { // the server lets go of the stream when it is done with it
				case <-served:
				case <-time.After(10 * stallTimeout):
					require.Fail(t, "the stream has no limit")
				}
				require.GreaterOrEqual(t, time.Since(start), stallTimeout)
				require.LessOrEqual(t, time.Since(start), stallTimeout+stallStep+time.Second)
				if tc.body != "" {
					time.Sleep(time.Second)
					_, err := stream.Write([]byte("b"))
					require.Error(t, err, "the server still takes the upload")
				}
				require.NoError(t, stream.SetReadDeadline(time.Now().Add(stallTimeout)))
				rsp, err := stream.ReadResponse()
				if err == nil {
					_, err = io.Copy(io.Discard, rsp.Body)
				}
				var reset *http3.Error
				require.ErrorAs(t, err, &reset)
				require.Equal(t, tc.code, reset.ErrorCode)
				require.True(t, reset.Remote)

				other := httptest.NewRequest(http.MethodGet, "https://site.example/", nil)
				other.RequestURI = ""
				other.Header.Set("X-Other", "1")
				rsp, err = client.RoundTrip(other)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, rsp.StatusCode)
				rsp.Body.Close()
			})
		})
	}
}

// A visitor who takes nothing of the answer costs the site its request after 60 s
// also while his upload goes on: Go's HTTP/2 client ends a cancelled request only
// after the body it sends has returned.
func TestStalledHTTP3AnswerEndsItsUpload(t *testing.T) {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	var released chan struct{}
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(released)
		_, err := io.ReadFull(r.Body, make([]byte, 1))
		assert.NoError(t, err)
		w.Header().Set("X-Pad", strings.Repeat("a", 30000))
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(10 * stallTimeout):
		}
	})
	var siteConn stdnet.Conn
	transport := &http.Transport{Protocols: protocols, DialContext: func(context.Context, string, string) (stdnet.Conn, error) {
		client, server := stdnet.Pipe()
		go (&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: backend})
		siteConn = client
		return client, nil
	}}
	target, err := url.Parse("http://backend.example")
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport, proxy.FlushInterval, proxy.ErrorLog = transport, -1, log.New(io.Discard, "", 0)
	visitHTTP3(t, limitHTTP3(proxy), 1024, func(t *testing.T, _ *quic.Conn, client *http3.ClientConn) {
		defer func() { siteConn.Close() }()
		released = make(chan struct{})
		start := time.Now()
		stream := askSlowly(t, client, "REPORT", "a")
		time.AfterFunc(stallTimeout-10*time.Second, func() { stream.Write([]byte("b")) }) // may meet the end of the test
		select {
		case <-released:
		case <-time.After(11 * stallTimeout):
			require.Fail(t, "the site was never let go")
		}
		require.InDelta(t, stallTimeout.Seconds(), time.Since(start).Seconds(), 1)
	})
}

// Every masquerade has the limit.
func TestMasqueradeLimitsHTTP3(t *testing.T) {
	site, err := newMasquerade(context.Background(), &Masquerade{Type: "string", String_: strings.Repeat("a", 30000)})
	require.NoError(t, err)
	visitHTTP3(t, site, 1024, func(t *testing.T, _ *quic.Conn, client *http3.ClientConn) {
		stream := askSlowly(t, client, http.MethodGet, "")
		rsp, err := stream.ReadResponse()
		require.NoError(t, err)
		time.Sleep(stallTimeout + 10*time.Second)
		require.NoError(t, stream.SetReadDeadline(time.Now().Add(stallTimeout)))
		_, err = io.Copy(io.Discard, rsp.Body)
		require.Error(t, err)
	})
}

// A string can have the status of a preliminary answer. Such a one would go out
// at once, without the limit and with nothing after it.
func TestMasqueradeStringIsNoPreliminaryAnswer(t *testing.T) {
	site, err := newMasquerade(context.Background(), &Masquerade{Type: "string", String_: "page", StringStatusCode: http.StatusEarlyHints})
	require.NoError(t, err)
	visitHTTP3(t, site, 1<<20, func(t *testing.T, _ *quic.Conn, client *http3.ClientConn) {
		rsp, err := askSlowly(t, client, http.MethodGet, "").ReadResponse()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, rsp.StatusCode)
		body, err := io.ReadAll(rsp.Body)
		require.NoError(t, err)
		require.Equal(t, "page", string(body))
	})
}

// The limit does not hide the panic of a broken site.
func TestLimitHTTP3KeepsPanics(t *testing.T) {
	handler := limitHTTP3(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.(*http3Answer).stalled.Store(true)
		panic("broken")
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.ProtoMajor = 3
	require.PanicsWithValue(t, "broken", func() { handler.ServeHTTP(httptest.NewRecorder(), r) })
}

// nginx closes an HTTP/3 connection after 75 s, whether anything was asked or
// not. One that has carried a tunnel stays.
func TestMasqueradeLeavesIdleHTTP3Visitors(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, client *http3.ClientConn)
		stay bool
	}{
		{"nothing asked", func(*testing.T, *http3.ClientConn) {}, false},
		{"page", func(t *testing.T, client *http3.ClientConn) {
			stream := askSlowly(t, client, http.MethodGet, "")
			rsp, err := stream.ReadResponse()
			require.NoError(t, err)
			_, err = io.Copy(io.Discard, rsp.Body)
			require.NoError(t, err)
		}, false},
		{"tunnel", func(t *testing.T, client *http3.ClientConn) {
			r := tunnelRequest(t)
			stream, err := client.OpenRequestStream(t.Context())
			require.NoError(t, err)
			require.NoError(t, stream.SendRequestHeader(r))
			rsp, err := stream.ReadResponse()
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, rsp.StatusCode)
			time.Sleep(10 * time.Minute)
			_, err = stream.Write([]byte{0x40, 0x99, 0}) // an unknown capsule
			require.NoError(t, err, "the tunnel is gone")
			stream.CancelRead(0)
			require.NoError(t, stream.Close())
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			visitHTTP3(t, http.NotFoundHandler(), 1<<20, func(t *testing.T, conn *quic.Conn, client *http3.ClientConn) {
				tc.do(t, client)
				start := time.Now()
				select {
				case <-conn.Context().Done():
					require.False(t, tc.stay, "closed after %v", time.Since(start))
					require.InDelta(t, siteIdleTimeout.Seconds(), time.Since(start).Seconds(), 0.1)
					var closed *quic.ApplicationError
					require.ErrorAs(t, context.Cause(conn.Context()), &closed)
					require.Equal(t, "keepalive timeout", closed.ErrorMessage)
				case <-time.After(20 * time.Minute):
					require.True(t, tc.stay, "still open")
				}
			})
		})
	}
}

// A request that comes while the connection is being closed is not answered,
// and a closed connection leaves no timer behind.
func TestHTTP3VisitorIsWatchedToTheEnd(t *testing.T) {
	var watched *visitorIdle
	site := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		watched = r.Context().Value(visitorIdleKey{}).(*visitorIdle)
	})
	visitHTTP3(t, site, 1<<20, func(t *testing.T, conn *quic.Conn, client *http3.ClientConn) {
		_, err := askSlowly(t, client, http.MethodGet, "").ReadResponse()
		require.NoError(t, err)
		require.NoError(t, conn.CloseWithError(0, ""))
		time.Sleep(time.Second)
		require.False(t, watched.timer.Stop(), "a timer holds the closed connection")
	})
	path, err := newPathMatcher(DefaultPath)
	require.NoError(t, err)
	l := &Listener{path: path, masquerade: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("answered") })}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), visitorIdleKey{}, &visitorIdle{left: true, over: true, timer: time.NewTimer(time.Hour)}))
	require.PanicsWithValue(t, http.ErrAbortHandler, func() { l.ServeHTTP(httptest.NewRecorder(), r) })
}

// The configured congestion control is for tunnels. A visitor is sent the site
// at the speed any other server on quic-go would send it with.
func TestCongestionControlIsForTunnels(t *testing.T) {
	const size, rate = 1 << 20, 100_000 // over ten seconds at the configured speed
	site := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, size)) })
	params := &internet.QuicParams{Congestion: "force-brutal", BrutalUp: rate}
	visitHTTP3With(t, site, 8<<20, params, func(t *testing.T, _ *quic.Conn, client *http3.ClientConn) {
		load := func() time.Duration {
			start := time.Now()
			stream := askSlowly(t, client, http.MethodGet, "")
			answer, err := stream.ReadResponse()
			require.NoError(t, err)
			n, err := io.Copy(io.Discard, answer.Body)
			require.NoError(t, err)
			require.EqualValues(t, size, n)
			return time.Since(start)
		}
		require.Less(t, load(), 2*time.Second, "a visitor")

		refused := askSlowly(t, client, http.MethodConnect, "")
		answer, err := refused.ReadResponse()
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, answer.Body)
		require.NoError(t, err)
		require.Less(t, load(), 2*time.Second, "a visitor whose tunnel was refused")

		tunnel, err := client.OpenRequestStream(t.Context())
		require.NoError(t, err)
		require.NoError(t, tunnel.SendRequestHeader(tunnelRequest(t)))
		answer, err = tunnel.ReadResponse()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, answer.StatusCode)
		require.Greater(t, load(), 5*time.Second, "a user")
	})
}

// It is given once, whatever it is, and also if nobody but users is answered.
func TestCongestionControlIsGivenOnce(t *testing.T) {
	given := 0
	use := useCongestion
	useCongestion = func(conn *quic.Conn, params *internet.QuicParams) {
		given++
		use(conn, params)
	}
	defer func() { useCongestion = use }()
	for name, site := range map[string]http.Handler{"with a site": http.NotFoundHandler(), "without": nil} {
		t.Run(name, func(t *testing.T) {
			given = 0
			visitHTTP3With(t, site, 1<<20, new(internet.QuicParams), func(t *testing.T, _ *quic.Conn, client *http3.ClientConn) {
				if site != nil {
					_, err := askSlowly(t, client, http.MethodGet, "").ReadResponse()
					require.NoError(t, err)
					require.Zero(t, given, "a visitor")
				}
				for range 2 {
					tunnel, err := client.OpenRequestStream(t.Context())
					require.NoError(t, err)
					require.NoError(t, tunnel.SendRequestHeader(tunnelRequest(t)))
					answer, err := tunnel.ReadResponse()
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, answer.StatusCode)
					synctest.Wait()
					require.Equal(t, 1, given)
				}
			})
		})
	}
}
