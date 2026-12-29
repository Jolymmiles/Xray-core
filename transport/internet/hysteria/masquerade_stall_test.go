package hysteria

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/apernet/quic-go/testutils/simnet"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// visitMasquerade runs do as the client of a server whose masquerade is site, on
// a simulated network and clock. The client's PINGs keep its connection open;
// window is what it takes of a stream before it has read it. Streams of users
// are echoed.
func visitMasquerade(t *testing.T, site http.Handler, window uint64, do func(t *testing.T, conn *quic.Conn, client *http3.ClientConn)) {
	t.Helper()
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		network := &simnet.Simnet{Router: &simnet.PerfectRouter{}}
		link := simnet.NodeBiDiLinkSettings{Latency: 10 * time.Millisecond}
		serverAddr := &net.UDPAddr{IP: net.IPv4(1, 0, 0, 1), Port: 443}
		serverConn := network.NewEndpoint(serverAddr, link)
		clientConn := network.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 2), Port: 1}, link)
		if err := network.Start(); err != nil {
			t.Fatal(err)
		}
		defer network.Close()

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		transport := &quic.Transport{Conn: serverConn}
		listener, err := transport.Listen(&tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{http3.NextProtoH3}}, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		l := &Listener{
			ctx: ctx, config: &Config{Auth: "password"}, masqHandler: site, quicParams: &internet.QuicParams{},
			addConn: func(_ context.Context, conn stat.Connection) {
				go func() {
					defer conn.Close()
					io.Copy(conn, conn) // until the test ends the connection
				}()
			},
			pktConn: serverConn, tr: transport, listener: listener, acceptDone: make(chan struct{}),
		}
		go l.keepAccepting()
		defer l.Close()

		dialer := &quic.Transport{Conn: clientConn}
		defer dialer.Close()
		conn, err := dialer.Dial(t.Context(), serverAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, &quic.Config{
			EnableDatagrams: true, KeepAlivePeriod: 10 * time.Second, InitialStreamReceiveWindow: window, MaxStreamReceiveWindow: window,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseWithError(0, "")
		do(t, conn, (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn))
	})
}

func openMasqueradeRequest(t *testing.T, client *http3.ClientConn, method, body string) *http3.RequestStream {
	t.Helper()
	stream, err := client.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.SendRequestHeader(httptest.NewRequest(method, "https://site.example/", nil)); err != nil {
		t.Fatal(err)
	}
	if body == "" {
		err = stream.Close()
	} else {
		_, err = io.WriteString(stream, body)
	}
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

// The site that the masquerade shows lets go of a visitor who stops, as nginx
// and Caddy do after 60 s; without it he holds a stream, and a request to the
// site behind, for as long as he sends PINGs.
func TestMasqueradeLetsGoOfStalledVisitors(t *testing.T) {
	const limit = 60 * time.Second
	long := strings.Repeat("a", 100000)
	type stall struct {
		name   string
		method string
		body   string
		site   func(w http.ResponseWriter, r *http.Request)
	}
	cases := []stall{
		{"upload", "REPORT", "a", func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }},
		{"answer", http.MethodGet, "", func(w http.ResponseWriter, _ *http.Request) {
			// Without a length ReverseProxy flushes from a timer, which waits for a
			// mutex beside the stalled write and keeps the clock of the bubble still.
			w.Header().Set("Content-Length", strconv.Itoa(len(long)))
			io.WriteString(w, long)
		}},
		{"answer of a site that says nothing more", http.MethodGet, "", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Pad", long[:30000])
			http.NewResponseController(w).Flush()
			<-r.Context().Done()
		}},
		{"trailers", http.MethodGet, "", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Trailer", "X-Pad")
			io.WriteString(w, "page")
			w.Header().Set("X-Pad", long[:4000])
		}},
	}
	// The answer of nginx is written here, the others by http3.
	for _, server := range []string{"", "nginx"} {
		for _, tt := range cases {
			t.Run(server+" "+tt.name, func(t *testing.T) {
				var released chan struct{}
				site := siteOverPipe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(released)
					if server != "" {
						w.Header().Set("Server", server)
					}
					tt.site(w, r)
				}))
				visitMasquerade(t, site, 1024, func(t *testing.T, _ *quic.Conn, client *http3.ClientConn) {
					released = make(chan struct{})
					start := time.Now()
					stream := openMasqueradeRequest(t, client, tt.method, tt.body)
					select {
					case <-released:
					case <-time.After(10 * limit):
						t.Error("the site still serves the visitor")
					}
					if took := time.Since(start); tt.name != "answer" && tt.name != "trailers" && (took < limit || took > limit+10*time.Second) {
						t.Errorf("the site was let go after %v", took)
					}
					time.Sleep(limit + 10*time.Second) // what the server itself still writes has the same time
					if err := stream.SetReadDeadline(time.Now().Add(limit)); err != nil {
						t.Fatal(err)
					}
					rsp, err := stream.ReadResponse()
					if err == nil {
						_, err = io.Copy(io.Discard, rsp.Body)
					}
					var reset *http3.Error
					if tt.name == "trailers" { // quic-go ends the stream in the middle of them
						if !errors.Is(err, io.ErrUnexpectedEOF) {
							t.Errorf("the stream ended with %v and %d bytes of trailers", err, len(rsp.Trailer.Get("X-Pad")))
						}
					} else if !errors.As(err, &reset) || !reset.Remote || server == "nginx" && reset.ErrorCode != http3.ErrCodeGeneralProtocolError {
						t.Errorf("the stream ended with %v, want a reset", err)
					}
				})
			})
		}
	}
}

// siteOverPipe returns the masquerade as a reverse proxy to a site that is in the
// bubble of the test as well.
func siteOverPipe(t *testing.T, site http.Handler) http.Handler {
	t.Helper()
	handler, err := NewMasquerade(t.Context(), &Config{MasqType: "proxy", MasqUrl: "http://site.example"})
	if err != nil {
		t.Fatal(err)
	}
	proxy := handler.(*httputil.ReverseProxy)
	proxy.Transport = siteTransport{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go http.Serve(&onePipe{conn: server}, site)
		return client, nil
	}}}
	proxy.FlushInterval = 0 // its timer waits for a mutex beside a stalled write, with the same effect as:
	// The log starts a goroutine that would keep the clock of the bubble still.
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) }
	return proxy
}

type onePipe struct{ conn net.Conn }

func (l *onePipe) Accept() (net.Conn, error) {
	if l.conn == nil {
		return nil, io.EOF
	}
	conn := l.conn
	l.conn = nil
	return conn, nil
}

func (*onePipe) Close() error   { return nil }
func (*onePipe) Addr() net.Addr { return &net.UnixAddr{Name: "site"} }

// A visitor who is only slow gets the whole page, and what belongs to a user has
// no limit.
func TestMasqueradeWaitsForSlowVisitorsAndUsers(t *testing.T) {
	const page = 20000
	for _, server := range []string{"", "nginx"} {
		site := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Server", server)
			w.Header().Set("X-Pad", strings.Repeat("a", 5000)) // more than the visitor takes at once
			w.Write(make([]byte, page))
		})
		visitMasquerade(t, site, 1024, func(t *testing.T, conn *quic.Conn, client *http3.ClientConn) {
			stream := openMasqueradeRequest(t, client, http.MethodGet, "")
			time.Sleep(20 * time.Second) // in the middle of the header
			rsp, err := stream.ReadResponse()
			if err != nil {
				t.Fatal(err)
			}
			got, start := 0, time.Now()
			for err == nil {
				var n int
				time.Sleep(20 * time.Second)
				n, err = rsp.Body.Read(make([]byte, 1024))
				got += n
			}
			if err != io.EOF || got != page {
				t.Errorf("a slow visitor got %d bytes and %v after %v", got, err, time.Since(start))
			}

			rsp, err = client.RoundTrip(&http.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: URLHost, Path: URLPath}, Header: http.Header{RequestHeaderAuth: {"password"}}})
			if err != nil || rsp.StatusCode != StatusAuthOK {
				t.Fatalf("the user was refused: %v, %v", rsp, err)
			}
			rsp.Body.Close()
			tunnel, err := conn.OpenStreamSync(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tunnel.Write(quicvarint.Append(nil, FrameTypeTCPRequest)); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				time.Sleep(time.Hour)
				if _, err := tunnel.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(tunnel, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// What a site says with a status below 100 is no answer, and not a 200 either.
func TestMasqueradeRefusesAStatusThatIsNone(t *testing.T) {
	for _, server := range []string{"Caddy", "nginx"} {
		t.Run(server, func(t *testing.T) {
			site, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer site.Close()
			said := make(chan error, 1) // or the visitor would get a reset for another reason
			go func() {
				conn, err := site.Accept()
				if err != nil {
					said <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err = http.ReadRequest(bufio.NewReader(conn)); err == nil {
					_, err = io.WriteString(conn, "HTTP/1.1 099 No\r\nServer: "+server+"\r\nContent-Length: 4\r\n\r\npage")
				}
				said <- err
			}()
			rsp, err := dialMasquerade(t, "http://"+site.Addr().String()).RoundTrip(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost/", nil))
			if err := receive(t, said); err != nil {
				t.Fatalf("the site did not answer: %v", err)
			}
			var reset *http3.Error
			if !errors.As(err, &reset) {
				t.Errorf("got %v and %v, want a reset", rsp, err)
			}
		})
	}
}
