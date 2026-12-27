package masque

import (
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
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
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
			l.serveHTTP2Conn(server, &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{http2.NextProtoTLS, "http/1.1"}})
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
		io.WriteString(tlsConn, http2.ClientPreface)
		peer.fr.WriteSettings()
		request(peer)
		close(asked)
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
			pings++
			<-asked
			require.NoError(t, peer.fr.WritePing(true, f.Data))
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
				io.Copy(io.Discard, conn)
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

// HTTP/3 connections of visitors end after the same time, tunnels do not. The
// client sends keep-alives, which do not count.
func TestVisitorIdleHTTP3(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		closed := make(chan time.Duration, 1)
		start := time.Now()
		v := newVisitorIdle(func() time.Duration { return 75 * time.Second }, func() { closed <- time.Since(start) })
		time.Sleep(50 * time.Second)
		v.begin() // a tunnel and a page beside it
		v.begin()
		time.Sleep(time.Hour)
		v.end()
		time.Sleep(time.Hour)
		require.Empty(t, closed)
		v.end()
		require.Equal(t, 2*time.Hour+125*time.Second, <-closed)
	})
}

// The first answer of the site can come while other visitors are already waiting.
func TestIdleTimeOfOpenConnectionsFollowsTheSite(t *testing.T) {
	t.Run("h3", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var timeout atomic.Int64
			timeout.Store(int64(siteIdleTimeout))
			closed := make(chan time.Duration, 1)
			start := time.Now()
			newVisitorIdle(func() time.Duration { return time.Duration(timeout.Load()) }, func() { closed <- time.Since(start) })
			time.Sleep(time.Second)
			timeout.Store(int64(caddyIdleTimeout))
			require.Equal(t, caddyIdleTimeout, <-closed)
		})
	})
	t.Run("h2", func(t *testing.T) {
		site := &webSite{Handler: http.NotFoundHandler()}
		site.caddy.Store(true)
		visit(t, site, func(t *testing.T, conn stdnet.Conn) {
			pings, goAway, open := visitHTTP2(t, conn, 10*time.Minute, func(*http2ClientPeer) {})
			require.Zero(t, pings)
			require.NotNil(t, goAway)
			require.Equal(t, caddyIdleTimeout, open)
		})
	})
}

// Caddy gives a visitor 10 s for the preface and then leaves without a GOAWAY.
func TestCaddySiteWaitsBrieflyForThePreface(t *testing.T) {
	site := &webSite{Handler: http.NotFoundHandler()}
	site.caddy.Store(true)
	for _, said := range []string{"", http2.ClientPreface[:10]} {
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
				for err == nil {
					f, err = fr.ReadFrame()
					_, goAway := f.(*http2.GoAwayFrame)
					require.False(t, goAway)
				}
				require.ErrorIs(t, err, io.EOF)
				require.Equal(t, 10*time.Second, time.Since(start))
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
			io.WriteString(tlsConn, http2.ClientPreface)
			peer.fr.WriteSettings()
			peer.writeHeaders(1, false, ":method", "POST", ":scheme", "https", ":authority", "site.example", ":path", "/")
			for range 3 {
				time.Sleep(pause)
				peer.fr.WriteData(1, false, []byte("x"))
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
		go func() {
			io.WriteString(tlsConn, http2.ClientPreface)
			peer.fr.WriteSettings()
			getPage(peer)
		}()
		for {
			f, err := peer.fr.ReadFrame()
			require.NoError(t, err)
			if _, ok := f.(*http2.HeadersFrame); ok {
				break
			}
		}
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
