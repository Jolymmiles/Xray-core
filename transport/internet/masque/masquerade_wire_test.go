package masque

import (
	"bufio"
	"bytes"
	"context"
	gotls "crypto/tls"
	"errors"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// rawSite answers a request for /name with answers[name], byte for byte.
func rawSite(t *testing.T, answers map[string]string) string {
	t.Helper()
	l, err := stdnet.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if r, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
					io.WriteString(conn, answers[strings.TrimPrefix(r.URL.Path, "/")])
				}
			}()
		}
	}()
	return "http://" + l.Addr().String()
}

// An HTTP/2 visitor gets the frames that the reverse proxy sends on Go's own
// server: a field that the site sends in its header and announces as a trailer
// is in both places. A 103 of the site stays here, as with nginx.
func TestMasqueradeHeadersBesideTrailers(t *testing.T) {
	const page = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\nX-Sum: early\r\n\r\n4\r\nbody\r\n0\r\nX-Sum: late\r\n\r\n"
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: rawSite(t, map[string]string{
		"both":  page,
		"hints": "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n" + page,
	})})
	for _, path := range []string{"both", "hints"} {
		t.Run(path, func(t *testing.T) {
			peer := dialHTTP2Peer(t, addr)
			peer.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/"+path)
			var blocks []string
			for ended := false; !ended; {
				switch f := peer.readFrame().(type) {
				case *http2.MetaHeadersFrame:
					block := f.PseudoValue("status")
					for _, h := range f.RegularFields() {
						if h.Name == "x-sum" {
							block += " " + h.Value
						}
					}
					blocks = append(blocks, block)
					ended = f.StreamEnded()
				case *http2.DataFrame:
					blocks = append(blocks, string(f.Data()))
					ended = f.StreamEnded()
				}
			}
			require.Equal(t, []string{"200 early", "body", " early late"}, blocks)
		})
	}
}

// An answer without a body ends with its headers, as those of nginx and Go do;
// an empty DATA frame after them would tell this server from both.
func TestHTTP2ServerEndsBodilessAnswersWithTheirHeaders(t *testing.T) {
	for _, tt := range []struct {
		method string
		status int
	}{{"HEAD", 200}, {"GET", 204}, {"GET", 304}} {
		t.Run(tt.method+http.StatusText(tt.status), func(t *testing.T) {
			peer, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Trailer", "X-Sum")
				w.WriteHeader(tt.status)
				w.Header().Set("X-Sum", "1")
			}))
			peer.writeHeaders(1, true, ":method", tt.method, ":scheme", "https", ":authority", "site.example", ":path", "/")
			for {
				if f, ok := peer.readFrame().(*http2.MetaHeadersFrame); ok {
					require.True(t, f.StreamEnded())
					break
				}
			}
			peer.requireSilence()
		})
	}
}

// What the handler wrote before it gave up reaches the visitor.
func TestHTTP2ServerSendsWhatPrecedesAnAbort(t *testing.T) {
	peer, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(make([]byte, 5000))
		panic(http.ErrAbortHandler)
	}))
	peer.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/")
	got := 0
	for {
		switch f := peer.readFrame().(type) {
		case *http2.DataFrame:
			require.False(t, f.StreamEnded())
			got += len(f.Data())
		case *http2.RSTStreamFrame:
			require.Equal(t, http2.ErrCodeInternal, f.ErrCode)
			require.Equal(t, 5000, got)
			return
		}
	}
}

// Nothing follows an answer that ended with its headers, whatever its handler
// did next.
func TestHTTP2ServerAbortAfterTheEndSendsNothing(t *testing.T) {
	peer, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		panic(http.ErrAbortHandler)
	}))
	peer.writeHeaders(1, true, ":method", "HEAD", ":scheme", "https", ":authority", "site.example", ":path", "/")
	peer.writeHeaders(3, true, ":method", "HEAD", ":scheme", "https", ":authority", "site.example", ":path", "/")
	for ended := map[uint32]bool{}; len(ended) < 2; {
		f := peer.readFrame()
		id := f.Header().StreamID
		require.False(t, ended[id], "%v after the end", f)
		if f, ok := f.(*http2.MetaHeadersFrame); ok {
			require.True(t, f.StreamEnded())
			ended[id] = true
		}
	}
	peer.requireSilence()
}

// requireSilence checks that the server has nothing more to send on any stream.
func (p *http2ClientPeer) requireSilence() {
	p.t.Helper()
	require.NoError(p.t, p.fr.WritePing(false, [8]byte{1}))
	for {
		f := p.readFrame()
		require.Zero(p.t, f.Header().StreamID, "%v after the end", f)
		if f, ok := f.(*http2.PingFrame); ok && f.IsAck() {
			return
		}
	}
}

// What was written before the handler gave up waits for the credit of a visitor
// who reads, as with nginx and net/http.
func TestHTTP2ServerAbortWaitsForCredit(t *testing.T) {
	const window, size = 65535, 70000
	peer, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(make([]byte, size))
		panic(http.ErrAbortHandler)
	}))
	peer.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/")
	for got := 0; ; {
		switch f := peer.readFrame().(type) {
		case *http2.DataFrame:
			if got += len(f.Data()); got == window {
				peer.awaitPong() // nothing more comes without credit
				require.NoError(t, peer.fr.WriteWindowUpdate(0, size))
				require.NoError(t, peer.fr.WriteWindowUpdate(1, size))
			}
		case *http2.RSTStreamFrame:
			require.Equal(t, http2.ErrCodeInternal, f.ErrCode)
			require.Equal(t, size, got)
			return
		}
	}
}

// A visitor who answers PINGs but takes nothing of an answer for a minute loses
// the stream, whatever the handler does. A tunnel stays.
func TestHTTP2ServerResetsStalledAnswers(t *testing.T) {
	page := func(size int, end func(http.ResponseWriter)) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Write(make([]byte, size))
			end(w)
		}
	}
	nothing := func(http.ResponseWriter) {}
	abort := func(http.ResponseWriter) { panic(http.ErrAbortHandler) }
	for _, tc := range []struct {
		name    string
		method  string
		handler http.HandlerFunc
	}{
		{"whole answer", "GET", page(70000, nothing)},
		{"broken answer", "GET", page(70000, abort)},
		{"handler still writing", "GET", page(70000, func(w http.ResponseWriter) {
			for range 10 {
				w.Write(make([]byte, 70000)) // the error is ignored, as by http.FileServer
			}
		})},
		{"handler waits for the site", "GET", func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, 70000))
			<-r.Context().Done()
		}},
		{"handler waits for the upload", "POST", func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, 70000))
			io.Copy(io.Discard, r.Body)
		}},
		{"refused tunnel", "CONNECT", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			w.Write(make([]byte, 70000))
		}},
		{"tunnel", "CONNECT", func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, 70000))
			<-r.Context().Done()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := stdnet.Pipe()
				defer client.Close()
				go serveHTTP2(context.Background(), server, tc.handler, func() time.Duration { return siteIdleTimeout })
				peer := &http2ClientPeer{t: t, conn: client, fr: http2.NewFramer(client, client)}
				peer.henc = hpack.NewEncoder(&peer.hbuf)
				start := time.Now()
				asked := make(chan struct{})
				go func() { // a pipe has no buffer: write beside the read below
					defer close(asked)
					io.WriteString(client, http2.ClientPreface)
					peer.fr.WriteSettings()
					if tc.method == "CONNECT" {
						peer.writeConnect(1)
					} else {
						peer.writeHeaders(1, tc.method == "GET", ":method", tc.method, ":scheme", "https", ":authority", "site.example", ":path", "/")
					}
				}()
				const patience = 10 * time.Minute
				for {
					client.SetReadDeadline(start.Add(patience))
					f, err := peer.fr.ReadFrame()
					if tc.name == "tunnel" && errors.Is(err, os.ErrDeadlineExceeded) {
						return
					}
					require.NoError(t, err)
					switch f := f.(type) {
					case *http2.PingFrame:
						if !f.IsAck() {
							<-asked
							require.NoError(t, peer.fr.WritePing(true, f.Data))
						}
					case *http2.DataFrame:
						require.False(t, f.StreamEnded(), "a cut answer passed as a whole one")
					case *http2.RSTStreamFrame:
						require.NotEqual(t, "tunnel", tc.name)
						require.Equal(t, http2.ErrCodeProtocol, f.ErrCode)
						require.Equal(t, stallTimeout, time.Since(start))
						return
					}
				}
			})
		})
	}
}

// An answer without a body has ended with its headers. A handler that then
// aborts leaves only the upload to stop, as when it returns.
func TestHTTP2ServerAbortAfterHeadersStopsUpload(t *testing.T) {
	peer, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		panic(http.ErrAbortHandler)
	}))
	peer.writeHeaders(1, false, ":method", "POST", ":scheme", "https", ":authority", "site.example", ":path", "/")
	for {
		if f, ok := peer.readFrame().(*http2.RSTStreamFrame); ok {
			require.Equal(t, http2.ErrCodeNo, f.ErrCode)
			return
		}
	}
}

// A status below 100 is none. Go refuses to send one, and a site can say it.
func TestHTTP2ServerRefusesAStatusThatIsNone(t *testing.T) {
	for _, status := range []int{0, 99, 1000} {
		peer, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, "page")
		}))
		peer.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/")
		reset, ok := peer.readFrame().(*http2.RSTStreamFrame)
		require.True(t, ok)
		require.Equal(t, http2.ErrCodeInternal, reset.ErrCode)
	}
}

// A 304 may name the length of the page that it does not have.
func TestMasqueradePassesA304WithALength(t *testing.T) {
	page := httptest.NewUnstartedServer(nil)
	page.TLS = &gotls.Config{NextProtos: []string{http2.NextProtoTLS}, GetConfigForClient: func(hello *gotls.ClientHelloInfo) (*gotls.Config, error) {
		if slices.Contains(hello.SupportedProtos, http2.NextProtoTLS) {
			return nil, nil
		}
		return &gotls.Config{Certificates: page.TLS.Certificates, NextProtos: []string{"none"}}, nil // no HTTP/1.1
	}}
	page.Config.TLSNextProto = map[string]func(*http.Server, *gotls.Conn, http.Handler){http2.NextProtoTLS: func(_ *http.Server, conn *gotls.Conn, _ http.Handler) {
		io.ReadFull(conn, make([]byte, len(http2.ClientPreface)))
		fr := http2.NewFramer(conn, conn)
		fr.WriteSettings()
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if f, ok := f.(*http2.HeadersFrame); ok {
				var header bytes.Buffer
				encoder := hpack.NewEncoder(&header)
				encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "304"})
				encoder.WriteField(hpack.HeaderField{Name: "content-length", Value: "50"})
				fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: header.Bytes(), EndHeaders: true, EndStream: true})
			}
		}
	}}
	page.StartTLS()
	defer page.Close()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: page.URL + "?", UrlInsecure: true, UrlXForwarded: true})
	want := answer{status: http.StatusNotModified, length: "50"}
	p := probe{method: http.MethodGet, path: "/"}
	require.Equal(t, want, askHTTP3(t, addr, p))
	require.Equal(t, want, askHTTP2(t, addr, p))
	require.Equal(t, http.StatusNotModified, askHTTP1(t, addr, []string{"http/1.1"}, p).status) // Go leaves out the length there
}
