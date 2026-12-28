package masque

import (
	"bufio"
	gotls "crypto/tls"
	"io"
	stdnet "net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// bareSite is a site of which the test sees and says every byte. It serves each
// connection with serve.
func bareSite(t *testing.T, network, addr string, serve func(conn stdnet.Conn)) stdnet.Listener {
	t.Helper()
	listener, err := stdnet.Listen(network, addr)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				serve(conn)
			}()
		}
	}()
	return listener
}

// receive takes what comes on ch, within the time a test may wait.
func receive[T any](t *testing.T, ch <-chan T) (v T) {
	t.Helper()
	select {
	case v = <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing came for 5 seconds")
	}
	return v
}

func dialHTTP1(t *testing.T, addr string) *gotls.Conn {
	t.Helper()
	conn, err := gotls.Dial("tcp", addr, clientTLS("http/1.1"))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn
}

// No tunnel begins over HTTP/1.1, so the site gets all a visitor says, and he
// all the site says: what is malformed, and how a connection ends, is up to it.
func TestMasqueradeHandsHTTP1ToTheSite(t *testing.T) {
	const page = "HTTP/1.1 400 Bad Request\r\nserver: raw\r\nETag: \"1\"\r\nConnection: close\r\nContent-Length: 2\r\n\r\nno"
	requests := []string{
		"GET / HTTP/1.1\r\n\r\n",
		"GET / HTTP/1.0\r\n\r\n",
		"GET /%zz HTTP/1.1\r\nHost: a b\r\nX A: b\r\n\r\n",
		"\x16\x03\x01 no HTTP\r\n\r\n",
	}
	got := make(chan string, 1)
	serve := func(conn stdnet.Conn) {
		var request strings.Builder
		for b := bufio.NewReader(conn); !strings.HasSuffix(request.String(), "\r\n\r\n"); {
			c, err := b.ReadByte()
			if err != nil {
				break
			}
			request.WriteByte(c)
		}
		got <- request.String()
		io.WriteString(conn, page)
	}
	socket := filepath.Join(t.TempDir(), "site.sock")
	bareSite(t, "unix", socket, serve)
	for name, url := range map[string]string{
		"TCP":    "http://" + bareSite(t, "tcp", "127.0.0.1:0", serve).Addr().String(),
		"socket": "unix://" + socket,
	} {
		t.Run(name, func(t *testing.T) {
			addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: url})
			for _, request := range requests {
				conn := dialHTTP1(t, addr)
				_, err := io.WriteString(conn, request)
				require.NoError(t, err)
				answer, err := io.ReadAll(conn)
				require.NoError(t, err)
				require.Equal(t, page, string(answer))
				require.Equal(t, request, receive(t, got))
			}
		})
	}
}

// A visitor who is still sending gets the answer that ended his connection.
func TestMasqueradeHTTP1AnswerBeforeTheUploadEnds(t *testing.T) {
	const page = "HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		io.ReadFull(conn, make([]byte, 10))
		io.WriteString(conn, page)
		conn.(*stdnet.TCPConn).CloseWrite()
		io.Copy(io.Discard, conn) // as nginx, for some seconds
	})
	conn := dialHTTP1(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String()}))
	_, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000000000\r\n\r\n")
	require.NoError(t, err)
	for range 100 {
		_, err := conn.Write(make([]byte, 16384))
		require.NoError(t, err)
	}
	answer, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.Equal(t, page, string(answer))
}

// The end of either side ends the other.
func TestMasqueradeHTTP1ConnectionsEndTogether(t *testing.T) {
	begun, ended := make(chan struct{}, 1), make(chan error, 1)
	site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		io.ReadFull(conn, make([]byte, 1))
		begun <- struct{}{}
		_, err := io.Copy(io.Discard, conn)
		ended <- err
	})
	masquerade := &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String()}
	t.Run("the visitor leaves", func(t *testing.T) {
		conn := dialHTTP1(t, listenMasquerade(t, masquerade))
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\n")
		require.NoError(t, err)
		receive(t, begun)
		conn.Close()
		require.NoError(t, receive(t, ended))
	})
	t.Run("the listener closes", func(t *testing.T) {
		listener, addr := newMasqueradeListener(t, masquerade)
		conn := dialHTTP1(t, addr)
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\n")
		require.NoError(t, err)
		receive(t, begun)
		listener.Close()
		_, err = conn.Read(make([]byte, 1))
		require.Error(t, err)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
		require.NotErrorIs(t, receive(t, ended), os.ErrDeadlineExceeded)
	})
}

// What the site breaks off does not reach the visitor as a whole, nor what he
// breaks off the site.
func TestMasqueradeHTTP1PassesOnABreak(t *testing.T) {
	broken := func(t *testing.T, conn stdnet.Conn) {
		t.Helper()
		_, err := io.Copy(io.Discard, conn)
		require.Error(t, err)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
	}
	reset := func(conn stdnet.Conn) {
		conn.(*stdnet.TCPConn).SetLinger(0)
		conn.Close()
	}
	t.Run("answer", func(t *testing.T) {
		read := make(chan struct{})
		site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
			io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\nhalf")
			select {
			case <-read:
				reset(conn)
			case <-time.After(5 * time.Second):
			}
		})
		conn := dialHTTP1(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String()}))
		_, err := io.ReadFull(conn, make([]byte, len("HTTP/1.1 200 OK\r\n\r\nhalf")))
		require.NoError(t, err)
		close(read)
		broken(t, conn)
	})
	t.Run("upload", func(t *testing.T) {
		begun, ended := make(chan struct{}, 1), make(chan error, 1)
		site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
			io.ReadFull(conn, make([]byte, 1))
			begun <- struct{}{}
			_, err := io.Copy(io.Discard, conn)
			ended <- err
		})
		conn := dialHTTP1(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String()}))
		_, err := io.WriteString(conn, "POST / HTTP/1.1\r\n")
		require.NoError(t, err)
		receive(t, begun)
		reset(conn.NetConn())
		err = receive(t, ended)
		require.Error(t, err)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
	})
}

// Where the requests have to be changed on their way, or the site is asked over
// TLS, the answers still say about the connection what the site says.
func TestMasqueradeHTTP1NamesTheConnectionAsTheSite(t *testing.T) {
	site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		for b := bufio.NewReader(conn); ; {
			r, err := http.ReadRequest(b)
			if err != nil {
				return
			}
			answer := "HTTP/1.1 200 OK\r\nServer: nginx\r\nConnection: " + strings.TrimPrefix(r.URL.Path, "/") + "\r\nContent-Length: 2\r\n\r\nok"
			if r.URL.Path == "/" {
				answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
			}
			io.WriteString(conn, answer)
			if r.URL.Path == "/close" {
				return
			}
		}
	})
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String() + "?", UrlXForwarded: true})
	for path, want := range map[string]string{"/keep-alive": "keep-alive", "/close": "close", "/": ""} {
		conn := dialHTTP1(t, addr)
		_, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: a\r\n\r\n")
		require.NoError(t, err)
		b := bufio.NewReader(conn)
		rsp, err := http.ReadResponse(b, nil)
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, rsp.Body)
		require.NoError(t, err)
		require.Equal(t, want == "close", rsp.Close, path) // ReadResponse takes this header away
		if want != "close" {
			require.Equal(t, want, rsp.Header.Get("Connection"), path)
		}
		if want == "close" {
			_, err = b.ReadByte()
			require.ErrorIs(t, err, io.EOF)
		}
	}
}

// A site that takes HTTP/2 without TLS would answer the preface of HTTP/2 in
// HTTP/2, which no server does on a connection that is for HTTP/1.1.
func TestMasqueradeHTTP1NeverBecomesHTTP2(t *testing.T) {
	const rest = "\r\n\r\nSM\r\n\r\n"
	got := make(chan string, 1)
	site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		b, _ := io.ReadAll(conn)
		got <- string(b)
	})
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String()})
	for sent, want := range map[string]string{
		"PRI * HTTP/2.0" + rest: "PRI * HTTP/1.1" + rest,
		"PRI / HTTP/2.0" + rest: "PRI / HTTP/2.0" + rest,
		"PRI * HTTP/2.1" + rest: "PRI * HTTP/2.1" + rest,
		"PRI * HTTP/2":          "PRI * HTTP/2",
		"P":                     "P",
		"GET / HTTP/1.1\r\n\r\nPRI * HTTP/2.0" + rest: "GET / HTTP/1.1\r\n\r\nPRI * HTTP/2.0" + rest,
	} {
		for _, step := range []int{1, len(sent)} {
			conn := dialHTTP1(t, addr)
			for part := range slices.Chunk([]byte(sent), step) {
				_, err := conn.Write(part)
				require.NoError(t, err)
			}
			closeWrite(conn)
			require.Equal(t, want, receive(t, got), "in steps of %d", step)
		}
	}
}

// A visitor who has gone, or a listener that has closed, leaves nothing to a site
// that is still at work and does not look at its connection.
func TestMasqueradeHTTP1ConnectionDoesNotOutliveItsVisitor(t *testing.T) {
	for _, how := range []string{"the visitor resets", "the listener closes", "the listener closes on an upload", "the visitor resets an upgrade"} {
		t.Run(how, func(t *testing.T) {
			begun, end := make(chan struct{}, 1), make(chan struct{})
			defer close(end)
			site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
				io.ReadFull(conn, make([]byte, 1))
				begun <- struct{}{}
				<-end
			})
			request, edited := "GET / HTTP/1.1\r\nHost: a\r\n\r\n", how == "the visitor resets an upgrade"
			if edited {
				request = "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: x\r\n\r\n"
			}
			listener, addr := newMasqueradeListener(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String(), UrlXForwarded: edited})
			conn := dialHTTP1(t, addr)
			_, err := io.WriteString(conn, request)
			require.NoError(t, err)
			receive(t, begun)
			if how == "the listener closes on an upload" { // which the site does not take
				conn.SetWriteDeadline(time.Now().Add(time.Second))
				_, err := conn.Write(make([]byte, 64<<20))
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			}
			if strings.HasPrefix(how, "the visitor") {
				breakOff(conn)
			} else {
				listener.Close()
			}
			require.Eventually(t, func() bool {
				l := listener.(*Listener)
				l.mu.Lock()
				defer l.mu.Unlock()
				return len(l.conns) == 0
			}, 5*time.Second, 10*time.Millisecond)
		})
	}
}

// A Unix socket that is closed with a part of the request unread says that it was
// reset, also if all of the answer has come. nginx closes it so after a 414.
func TestMasqueradeHTTP1SiteRefusesOnAUnixSocket(t *testing.T) {
	const page = "HTTP/1.1 414 Request-URI Too Large\r\nConnection: close\r\nContent-Length: 2\r\n\r\nno"
	socket := filepath.Join(t.TempDir(), "site.sock")
	bareSite(t, "unix", socket, func(conn stdnet.Conn) {
		io.ReadFull(conn, make([]byte, 5))
		io.WriteString(conn, page)
	})
	conn := dialHTTP1(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: "unix://" + socket}))
	_, err := io.WriteString(conn, "GET /long HTTP/1.1\r\nHost: a\r\n\r\n")
	require.NoError(t, err)
	answer, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.Equal(t, page, string(answer))
}

// A visitor may end his side of TLS and still wait. nginx looks for the end of TCP only
// while it works on an answer, and gives none after it.
func TestMasqueradeHTTP1AnswersAfterTheEndOfTLS(t *testing.T) {
	ended := make(chan struct{})
	site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		b := bufio.NewReader(conn)
		for {
			r, err := http.ReadRequest(b)
			if err != nil {
				return
			}
			io.Copy(io.Discard, r.Body)
			<-ended
			conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err := b.Peek(1); err == io.EOF {
				return
			}
			conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage")
		}
	})
	for _, masquerade := range []*Masquerade{{}, {UrlXForwarded: true}} {
		masquerade.Type, masquerade.Url = "proxy", "http://"+site.Addr().String()
		conn := dialHTTP1(t, listenMasquerade(t, masquerade))
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		require.NoError(t, err)
		require.NoError(t, conn.CloseWrite())
		select {
		case <-ended:
		default:
			close(ended)
		}
		rsp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		page, err := io.ReadAll(rsp.Body)
		require.NoError(t, err)
		require.Equal(t, "page", string(page))
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF) // the site has learnt of it

		for _, half := range []string{"GET / HT", "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nbody"} {
			conn = dialHTTP1(t, listenMasquerade(t, masquerade))
			_, err = io.WriteString(conn, half)
			require.NoError(t, err)
			require.NoError(t, conn.CloseWrite())
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			io.Copy(io.Discard, conn)
			_, err = conn.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF, half)
		}
	}
}

// What follows an unclear request is not left in the way of the refusal: closing on
// unread data resets the connection.
func TestMasqueradeHTTP1ReadsOnAfterAnUnclearRequest(t *testing.T) {
	const page = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
	took := make(chan struct{})
	site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		if _, err := conn.Read(make([]byte, 1)); err != nil {
			return
		}
		go io.Copy(io.Discard, conn)
		<-took
		io.WriteString(conn, page)
	})
	conn := dialHTTP1(t, listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://" + site.Addr().String(), UrlXForwarded: true}))
	_, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n")
	require.NoError(t, err)
	_, err = conn.Write(make([]byte, 16<<20)) // more than sockets hold
	require.NoError(t, err)
	close(took)
	got := make([]byte, len(page))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, page, string(got))
}
