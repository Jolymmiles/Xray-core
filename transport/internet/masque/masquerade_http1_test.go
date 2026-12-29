package masque

import (
	"bufio"
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet/stall"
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

// A visitor can end his side of TLS and go on reading. nginx gives him the rest of the
// answer; without one to give it closes, and does so on an end of TCP in any case.
func TestMasqueradeHTTP1AnswersAfterTheEndOfTLS(t *testing.T) {
	const size = 32 << 20 // more than sockets hold
	ended := make(chan struct{}, 1)
	serve := func(pause time.Duration) func(stdnet.Conn) {
		return func(conn stdnet.Conn) {
			b := bufio.NewReader(conn)
			r, err := http.ReadRequest(b)
			if err != nil {
				return
			}
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				return
			}
			fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", size+8)
			select {
			case <-ended:
			case <-t.Context().Done():
				return
			}
			conn.Write(make([]byte, size))
			below := conn
			if c, ok := conn.(*gotls.Conn); ok {
				below = c.NetConn()
				b.Peek(1) // the end of TLS
			}
			for range 2 {
				time.Sleep(pause)
				below.SetReadDeadline(time.Now().Add(time.Millisecond))
				if _, err := below.Read(make([]byte, 1)); err == io.EOF {
					return
				}
				io.WriteString(conn, "tail")
			}
			below.SetReadDeadline(time.Now().Add(10 * time.Second))
			if below == conn {
				conn.Read(make([]byte, 1))
			}
		}
	}
	plain := "http://" + bareSite(t, "tcp", "127.0.0.1:0", serve(answerPause*2)).Addr().String()
	certificate, _ := cert.MustGenerate(nil)
	pair, err := gotls.X509KeyPair(certificate.ToPEM())
	require.NoError(t, err)
	secure := "https://" + bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		tlsConn := gotls.Server(conn, &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"http/1.1"}})
		defer tlsConn.Close()
		serve(answerPause * 2)(tlsConn)
	}).Addr().String()
	for _, masquerade := range []*Masquerade{{Url: plain}, {Url: plain, UrlXForwarded: true}, {Url: secure, UrlInsecure: true}} {
		masquerade.Type = "proxy"
		conn := dialHTTP1(t, listenMasquerade(t, masquerade))
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		require.NoError(t, err)
		b := bufio.NewReader(conn)
		rsp, err := http.ReadResponse(b, nil)
		require.NoError(t, err)
		require.NoError(t, conn.CloseWrite())
		ended <- struct{}{}
		time.Sleep(answerPause * 2) // the visitor stops, and not the site
		page, err := io.ReadAll(rsp.Body)
		require.NoError(t, err, masquerade.Url)
		require.Equal(t, "tailtail", string(page[size:]))
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = b.ReadByte()
		require.ErrorIs(t, err, io.EOF, masquerade.Url)

		const upload = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n"
		for _, half := range []string{"GET / HT", upload, upload + "body", upload + "ab\r\n\r\n", "\r\n\r\n"} {
			conn = dialHTTP1(t, listenMasquerade(t, masquerade))
			_, err = io.WriteString(conn, half)
			require.NoError(t, err)
			require.NoError(t, conn.CloseWrite())
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, err = conn.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF, "%s after %q", masquerade.Url, half)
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

// handInBubble hands a visitor's connection to a site that is the other end of a
// pipe, where every write waits for its reader, and returns the visitor's end.
func handInBubble(t *testing.T, s *webSite, site func(conn stdnet.Conn)) (visitor stdnet.Conn, handed <-chan struct{}) {
	t.Helper()
	return handOverInBubble(t, s, func(conn stdnet.Conn) stdnet.Conn { return conn }, site)
}

// handOverInBubble is the same with something over the connection to the site.
func handOverInBubble(t *testing.T, s *webSite, over func(stdnet.Conn) stdnet.Conn, site func(conn stdnet.Conn)) (visitor stdnet.Conn, handed <-chan struct{}) {
	t.Helper()
	siteEnd, atSite := stdnet.Pipe()
	visitor, conn := stdnet.Pipe()
	var served sync.WaitGroup
	t.Cleanup(func() {
		for _, end := range []stdnet.Conn{siteEnd, atSite, visitor, conn} {
			end.Close()
		}
		served.Wait()
	})
	s.dial = func(context.Context) (stdnet.Conn, error) { return over(siteEnd), nil }
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handHTTP1(t.Context(), conn)
	}()
	served.Go(func() { site(atSite) })
	return visitor, done
}

// letGo waits for the end of a connection by the clock of the bubble.
func letGo(t *testing.T, handed <-chan struct{}) {
	t.Helper()
	select {
	case <-handed:
	case <-time.After(time.Hour):
		t.Fatal("the connection is held for an hour")
	}
}

// endedSite is a site that ends its side at once and reads no more.
type endedSite struct{ stdnet.Conn }

func (endedSite) Read([]byte) (int, error) { return 0, io.EOF }

// A site that has ended its side while a write to it is under way has some seconds
// to take the rest.
func TestMasqueradeHTTP1SiteThatHasEndedIsLetGo(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		siteEnd, atSite := stdnet.Pipe()
		visitor, conn := stdnet.Pipe()
		t.Cleanup(func() {
			for _, end := range []stdnet.Conn{siteEnd, atSite, visitor, conn} {
				end.Close()
			}
		})
		s := &webSite{dial: func(context.Context) (stdnet.Conn, error) { return endedSite{siteEnd}, nil }}
		handed := make(chan struct{})
		go func() {
			defer close(handed)
			s.handHTTP1(t.Context(), conn)
		}()
		go io.Copy(io.Discard, visitor)
		go func() {
			io.WriteString(visitor, uploadHeader)
			visitor.Write(make([]byte, 64<<10))
		}()
		start := time.Now()
		letGo(t, handed)
		require.LessOrEqual(t, time.Since(start), 2*lingerTimeout)
	})
}

const uploadHeader = "POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000000\r\n\r\n"

// A site that takes no more of an upload and says nothing would hold the
// connection for ever: nobody reads from the visitor, who may be gone.
func TestMasqueradeHTTP1StuckUploadEnds(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		visitor, handed := handInBubble(t, &webSite{}, func(conn stdnet.Conn) { io.ReadFull(conn, make([]byte, 10)) })
		go io.WriteString(visitor, uploadHeader)
		synctest.Wait()
		visitor.Close()
		start := time.Now()
		letGo(t, handed)
		// The site takes the start of the first step. When in it shows to nobody, so it
		// counts to its end. The step in which the time is over is waited for as well.
		require.GreaterOrEqual(t, time.Since(start), siteStallTimeout)
		require.LessOrEqual(t, time.Since(start), siteStallTimeout+2*stall.Step)
	})
}

// The answer of a site that leaves the upload unread goes on for as long as it takes.
func TestMasqueradeHTTP1LongAnswerBesideAnUploadLeftUnread(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		const parts = 60
		visitor, handed := handInBubble(t, &webSite{}, func(conn stdnet.Conn) {
			io.ReadFull(conn, make([]byte, 10))
			for range parts {
				time.Sleep(time.Minute)
				io.WriteString(conn, "part")
			}
			conn.Close()
		})
		go io.WriteString(visitor, uploadHeader)
		got := make([]byte, parts*len("part"))
		_, err := io.ReadFull(visitor, got)
		require.NoError(t, err)
		receive(t, handed)
	})
}

// A visitor who leaves in the middle of the answer takes his unread upload with him.
func TestMasqueradeHTTP1UploadLeftUnreadEndsWithItsVisitor(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		visitor, handed := handInBubble(t, &webSite{}, func(conn stdnet.Conn) {
			io.ReadFull(conn, make([]byte, 10))
			for {
				if _, err := io.WriteString(conn, "part"); err != nil {
					return
				}
				time.Sleep(time.Second)
			}
		})
		go io.WriteString(visitor, uploadHeader)
		_, err := io.ReadFull(visitor, make([]byte, 4))
		require.NoError(t, err)
		visitor.Close()
		select {
		case <-handed:
		case <-time.After(10 * time.Second):
			t.Error("the connection is still held")
		}
	})
}

// The same where the visitor goes on before the site has said whether it leaves HTTP.
func TestMasqueradeHTTP1UnansweredUpgradeEnds(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		visitor, handed := handInBubble(t, &webSite{forwarded: true}, func(conn stdnet.Conn) { io.Copy(io.Discard, conn) })
		go io.WriteString(visitor, "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nearly")
		synctest.Wait()
		visitor.Close()
		select {
		case <-handed:
		case <-time.After(time.Hour):
			t.Error("the connection is still held")
		}
	})
}

// A site that reads slowly gets all of the upload, however long that takes. It is let
// go only when it takes nothing more.
func TestMasqueradeHTTP1SlowUploadGoesOn(t *testing.T) {
	for name, stops := range map[string]bool{"to the end": false, "until it stops": true} {
		t.Run(name, func(t *testing.T) {
			captureLogs(t)
			synctest.Test(t, func(t *testing.T) {
				// The site reads in the middle of a step of the writer.
				const pause, answer = 22 * time.Second, "HTTP/1.1 200 OK\r\n\r\n"
				body := make([]byte, 40<<10) // more than goes into one write
				stopped := make(chan time.Time, 1)
				visitor, handed := handInBubble(t, &webSite{}, func(conn stdnet.Conn) {
					for left := len(uploadHeader) + len(body); left > 0; {
						time.Sleep(pause)
						n, err := conn.Read(make([]byte, min(left, 1<<10)))
						if left -= n; err != nil {
							t.Errorf("the upload broke off with %d bytes left: %v", left, err)
							return
						}
						if stops && left < 20<<10 {
							stopped <- time.Now()
							return
						}
					}
					io.WriteString(conn, answer)
					conn.Close()
				})
				go func() {
					io.WriteString(visitor, uploadHeader)
					visitor.Write(body)
				}()
				if stops {
					letGo(t, handed)
					held := time.Since(receive(t, stopped))
					require.GreaterOrEqual(t, held, siteStallTimeout)
					require.LessOrEqual(t, held, siteStallTimeout+2*stall.Step)
					return
				}
				require.NoError(t, visitor.SetReadDeadline(time.Now().Add(time.Hour)))
				got := make([]byte, len(answer))
				_, err := io.ReadFull(visitor, got)
				require.NoError(t, err)
				require.Equal(t, answer, string(got))
			})
		})
	}
}

// A site that has said something shifts the time by which it is let go into the middle
// of a write. What it takes then counts, though the write has not returned.
func TestMasqueradeHTTP1SlowUploadCountsTheLastWrite(t *testing.T) {
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		const interim = "HTTP/1.1 100 Continue\r\n\r\n"
		took := make(chan time.Time, 1)
		visitor, handed := handInBubble(t, &webSite{}, func(conn stdnet.Conn) {
			io.ReadFull(conn, make([]byte, len(uploadHeader)))
			time.Sleep(2 * time.Second)
			io.WriteString(conn, interim)
			time.Sleep(siteStallTimeout - time.Second)
			if _, err := conn.Read(make([]byte, 1)); err != nil {
				t.Error("the upload broke off: ", err)
			}
			took <- time.Now()
		})
		go func() {
			io.WriteString(visitor, uploadHeader)
			visitor.Write(make([]byte, 16<<10))
		}()
		require.NoError(t, visitor.SetReadDeadline(time.Now().Add(time.Hour)))
		_, err := io.ReadFull(visitor, make([]byte, len(interim)))
		require.NoError(t, err)
		letGo(t, handed)
		held := time.Since(receive(t, took))
		require.GreaterOrEqual(t, held, siteStallTimeout)
		require.LessOrEqual(t, held, siteStallTimeout+2*stall.Step)
	})
}

// overSiteConn stands for TLS over the connection to the site.
type overSiteConn struct{ stdnet.Conn }

func (c overSiteConn) NetConn() stdnet.Conn { return c.Conn }

// TLS can write of itself while the end of the handoff depends on an answer only, as
// when the site asks for new keys. A write that then goes on past the time does not
// keep the connections for good.
func TestMasqueradeHTTP1WriteOfTLSWhileSwitching(t *testing.T) {
	for name, takes := range map[string]bool{"site takes it": true, "site does not": false} {
		t.Run(name, func(t *testing.T) {
			captureLogs(t)
			synctest.Test(t, func(t *testing.T) {
				const upgrade = "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
				start := time.Now()
				over := func(conn stdnet.Conn) stdnet.Conn {
					under := &siteConn{Conn: conn}
					time.AfterFunc(siteStallTimeout-time.Second, func() { under.Write(make([]byte, 1)) })
					return overSiteConn{under}
				}
				visitor, handed := handOverInBubble(t, &webSite{forwarded: true}, over, func(conn stdnet.Conn) {
					if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
						t.Error(err)
					}
					time.Sleep(time.Until(start.Add(siteStallTimeout + time.Second)))
					if takes {
						if _, err := conn.Read(make([]byte, 1)); err != nil {
							t.Error("the write of TLS broke off: ", err)
						}
					}
				})
				go io.WriteString(visitor, upgrade+"early")
				synctest.Wait()
				visitor.Close()
				letGo(t, handed)
				held := siteStallTimeout
				if takes { // which counts from then on
					held += siteStallTimeout + time.Second
				}
				require.GreaterOrEqual(t, time.Since(start), held)
				require.LessOrEqual(t, time.Since(start), held+2*stall.Step)
			})
		})
	}
}

// What a site says or takes while it is looked at whether it is stuck counts, however
// long that takes.
func TestUploadWriterCountsWhatHappensMeanwhile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		began := time.Now().UnixNano()
		time.Sleep(siteStallTimeout)
		now := time.Now().UnixNano()
		under := &siteConn{}
		w := &uploadWriter{site: under, under: under, answered: &answerReader{}, began: began}
		w.answered.asked.Store(began)
		require.Zero(t, w.left(now))
		under.step.Store(now - int64(time.Second))
		require.Equal(t, stall.Step, w.left(now), "in a step")
		under.step.Store(0)
		time.Sleep(time.Millisecond)
		for _, happened := range []*atomic.Int64{&w.answered.asked, &under.taken} {
			before := happened.Swap(time.Now().UnixNano())
			time.Sleep(2 * siteStallTimeout)
			require.GreaterOrEqual(t, w.left(now), siteStallTimeout)
			happened.Store(before)
		}
	})
}

// The timer is off when a write has ended, also when it was just running.
func TestUploadWriterStopsItsTimer(t *testing.T) {
	siteEnd, atSite := stdnet.Pipe()
	defer siteEnd.Close()
	defer atSite.Close()
	go io.Copy(io.Discard, atSite)
	under := &siteConn{Conn: siteEnd}
	w := newUploadWriter(under, under, &answerReader{})
	w.answered.asked.Store(1)
	var checks sync.WaitGroup
	defer checks.Wait()
	done := make(chan struct{})
	defer close(done)
	checks.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				w.check()
			}
		}
	})
	for range 20000 {
		if _, err := w.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		if w.timer.Stop() {
			t.Fatal("the timer still runs")
		}
	}
}

// The user and password in the url go nowhere, as in upstream: Go's proxy leaves them
// out over every version, so they are no reason to ask the site for each request.
func TestMasqueradeProxyKeepsThePasswordOfTheURL(t *testing.T) {
	logs := captureLogs(t)
	asked := make(chan string, 1)
	site := bareSite(t, "tcp", "127.0.0.1:0", func(conn stdnet.Conn) {
		var request strings.Builder
		for b := bufio.NewReader(conn); !strings.HasSuffix(request.String(), "\r\n\r\n"); {
			line, err := b.ReadString('\n')
			if err != nil {
				return
			}
			request.WriteString(line)
		}
		asked <- request.String()
		io.WriteString(conn, "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	})
	for _, forwarded := range []bool{false, true} { // HTTP/1.1 is handed over as it is, or changed on its way
		addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://user:geheim@" + site.Addr().String(), UrlXForwarded: forwarded})
		p := probe{method: http.MethodGet, path: "/"}
		for version, ask := range map[string]func() answer{
			"HTTP/1.1": func() answer { return askHTTP1(t, addr, []string{"http/1.1"}, p) },
			"HTTP/2":   func() answer { return askHTTP2(t, addr, p) },
			"HTTP/3":   func() answer { return askHTTP3(t, addr, p) },
		} {
			got := ask()
			require.Equal(t, http.StatusUnauthorized, got.status, version)
			require.NotContains(t, fmt.Sprint(got), "geheim", version)
			request := receive(t, asked)
			require.Contains(t, request, "GET / HTTP/1.1\r\n", version)
			require.NotContains(t, request, "Authorization", version)
			require.NotContains(t, request, "geheim", version)
		}
	}
	site.Close()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: "http://user:geheim@" + site.Addr().String()})
	require.Equal(t, http.StatusBadGateway, askHTTP1(t, addr, []string{"http/1.1"}, probe{method: http.MethodGet, path: "/"}).status)
	require.Contains(t, logs.String(), "site is not there")
	require.NotContains(t, logs.String(), "geheim")
	_, err := newMasquerade(context.Background(), &Masquerade{Type: "proxy", Url: "http://user:geheim%zz@localhost"})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "geheim")
}

// Over HTTP/1.1 a request that does not say how long its body is has one all the same.
func TestMasqueradeProxyKeepsChunkedBodies(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		fmt.Fprint(w, r.Method, " ", string(body), " ", err)
	}))
	defer site.Close()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL + "/base"}) // is asked for each request
	for _, method := range []string{http.MethodGet, http.MethodOptions, "MKCOL", http.MethodPost} {
		conn := dialHTTP1(t, addr)
		_, err := io.WriteString(conn, method+" / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n")
		require.NoError(t, err)
		rsp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		got, err := io.ReadAll(rsp.Body)
		require.NoError(t, err)
		require.Equal(t, method+" body <nil>", string(got))
	}
}

// sipConn takes a little at a time.
type sipConn struct {
	stdnet.Conn
	pause time.Duration
}

func (c sipConn) Read(p []byte) (int, error) {
	time.Sleep(c.pause)
	return c.Conn.Read(p[:min(len(p), 1<<10)])
}

// The same under TLS, which cannot go on with a write that a deadline has cut.
func TestMasqueradeHTTP1SlowUploadOverTLS(t *testing.T) {
	const answer = "HTTP/1.1 200 OK\r\n\r\n"
	certificate, _ := cert.MustGenerate(nil)
	pair, err := gotls.X509KeyPair(certificate.ToPEM())
	require.NoError(t, err)
	captureLogs(t)
	synctest.Test(t, func(t *testing.T) {
		body := make([]byte, 40<<10)
		secure := func(conn stdnet.Conn) stdnet.Conn {
			client := gotls.Client(&siteConn{Conn: conn}, &gotls.Config{InsecureSkipVerify: true})
			assert.NoError(t, client.Handshake()) // as the dialer does
			return client
		}
		visitor, _ := handOverInBubble(t, &webSite{}, secure, func(conn stdnet.Conn) {
			secure := gotls.Server(sipConn{conn, 40 * time.Second}, &gotls.Config{Certificates: []gotls.Certificate{pair}})
			if n, err := io.CopyN(io.Discard, secure, int64(len(uploadHeader)+len(body))); err != nil {
				t.Errorf("the upload broke off after %d bytes: %v", n, err)
				return
			}
			io.WriteString(secure, answer)
		})
		go func() {
			io.WriteString(visitor, uploadHeader)
			visitor.Write(body)
		}()
		visitor.SetReadDeadline(time.Now().Add(time.Hour))
		got := make([]byte, len(answer))
		_, err := io.ReadFull(visitor, got)
		require.NoError(t, err)
		require.Equal(t, answer, string(got))
	})
}

// What is written to a site over TLS goes through a siteConn as well.
func TestSiteDialerNotesWhatASiteOverTLSTakes(t *testing.T) {
	site := httptest.NewTLSServer(http.NotFoundHandler())
	defer site.Close()
	dial, _ := siteDialer(&Masquerade{Type: "proxy", Url: site.URL, UrlInsecure: true})
	conn, err := dial(t.Context())
	require.NoError(t, err)
	defer conn.Close()
	under := siteConnOf(conn)
	require.NotNil(t, under)
	require.NotZero(t, under.taken.Load())
}

// A visitor who writes a body that cannot be understood is told so, as by a web
// server. One who has gone in the middle of it is not.
func TestMasqueradeProxyRefusesMalformedChunks(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }))
	defer site.Close()
	addr := listenMasquerade(t, &Masquerade{Type: "proxy", Url: site.URL + "/base"})
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for body, status := range map[string]int{"0x4\r\nbody\r\n0\r\n\r\n": http.StatusBadRequest, "2\r\nbody\r\n0\r\n\r\n": http.StatusBadRequest, "4\r\nbo": 0} {
			conn := dialHTTP1(t, addr)
			_, err := io.WriteString(conn, method+" / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"+body)
			require.NoError(t, err)
			require.NoError(t, conn.CloseWrite())
			got, err := io.ReadAll(conn)
			require.NoError(t, err)
			if status == 0 {
				require.Empty(t, string(got), "%s %q", method, body)
				continue
			}
			rsp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(string(got))), nil)
			require.NoError(t, err, "%s %q", method, body)
			require.Equal(t, status, rsp.StatusCode)
			require.True(t, rsp.Close)
		}
	}
}
