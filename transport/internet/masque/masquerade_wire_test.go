package masque

import (
	"bufio"
	"io"
	stdnet "net"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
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
// is in both places, and 1xx answers do not replace the final one.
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
			want := []string{"200 early", "body", " early late"}
			if path == "hints" {
				want = append([]string{"103"}, want...)
			}
			require.Equal(t, want, blocks)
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
			peer.awaitPong() // and nothing follows on the stream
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
	for answers := 0; answers < 2; {
		switch f := peer.readFrame().(type) {
		case *http2.MetaHeadersFrame:
			require.True(t, f.StreamEnded())
			answers++
		case *http2.RSTStreamFrame:
			t.Fatal("a reset after the end")
		}
	}
	require.NoError(t, peer.fr.WritePing(false, [8]byte{1}))
	for {
		switch f := peer.readFrame().(type) {
		case *http2.RSTStreamFrame:
			t.Fatal("a reset after the end")
		case *http2.PingFrame:
			if f.IsAck() {
				return
			}
		}
	}
}

// A visitor who grants no more credit does not keep a stream whose handler gave
// up: it gets what its window takes, and the reset.
func TestHTTP2ServerAbortDoesNotWaitForCredit(t *testing.T) {
	const window = 65535
	peer, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(make([]byte, window+1000))
		panic(http.ErrAbortHandler)
	}))
	peer.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "site.example", ":path", "/")
	got := 0
	for {
		switch f := peer.readFrame().(type) {
		case *http2.DataFrame:
			got += len(f.Data())
		case *http2.RSTStreamFrame:
			require.Equal(t, http2.ErrCodeInternal, f.ErrCode)
			require.Equal(t, window, got)
			return
		}
	}
}
