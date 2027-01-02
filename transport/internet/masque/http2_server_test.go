package masque

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func serveHTTP2Pipe(t *testing.T, handler http.Handler) net.Conn {
	t.Helper()
	client, server := tcpPipe(t)
	done := make(chan struct{})
	go func() {
		serveHTTP2(context.Background(), server, handler, nil)
		close(done)
	}()
	t.Cleanup(func() {
		client.Close()
		server.Close()
		<-done
	})
	return client
}

type http2ClientPeer struct {
	t    *testing.T
	conn net.Conn
	fr   *http2.Framer
	hbuf bytes.Buffer
	henc *hpack.Encoder
}

func newHTTP2ClientPeer(t *testing.T, handler http.Handler) (*http2ClientPeer, []http2.Setting) {
	t.Helper()
	return newHTTP2ClientPeerOn(t, serveHTTP2Pipe(t, handler))
}

func newHTTP2ClientPeerOn(t *testing.T, conn net.Conn) (*http2ClientPeer, []http2.Setting) {
	t.Helper()
	p := &http2ClientPeer{t: t, conn: conn, fr: http2.NewFramer(conn, conn)}
	p.henc = hpack.NewEncoder(&p.hbuf)
	p.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	_, err := io.WriteString(conn, http2.ClientPreface)
	require.NoError(t, err)
	require.NoError(t, p.fr.WriteSettings())

	f := p.readFrame()
	require.IsType(t, &http2.SettingsFrame{}, f)
	var settings []http2.Setting
	f.(*http2.SettingsFrame).ForeachSetting(func(s http2.Setting) error {
		settings = append(settings, s)
		return nil
	})
	f = p.readFrame()
	require.IsType(t, &http2.WindowUpdateFrame{}, f)
	require.Equal(t, uint32(http2ConnectionWindow-http2DefaultWindow), f.(*http2.WindowUpdateFrame).Increment)
	f = p.readFrame()
	require.True(t, f.(*http2.SettingsFrame).IsAck())
	require.NoError(t, p.fr.WriteSettingsAck())
	return p, settings
}

func (p *http2ClientPeer) readFrame() http2.Frame {
	p.t.Helper()
	p.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := p.fr.ReadFrame()
	require.NoError(p.t, err)
	return f
}

// writeHeaders may run beside the test, so it does not end it.
func (p *http2ClientPeer) writeHeaders(streamID uint32, endStream bool, fields ...string) {
	p.t.Helper()
	assert.NoError(p.t, p.tryWriteHeaders(streamID, endStream, fields...))
}

// tryWriteHeaders is for a server that may have closed the connection.
func (p *http2ClientPeer) tryWriteHeaders(streamID uint32, endStream bool, fields ...string) error {
	p.hbuf.Reset()
	for i := 0; i < len(fields); i += 2 {
		if err := p.henc.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]}); err != nil {
			return err
		}
	}
	block := p.hbuf.Bytes()
	chunk := block[:min(len(block), http2DefaultFrameSize)]
	block = block[len(chunk):]
	err := p.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: chunk,
		EndHeaders:    len(block) == 0,
		EndStream:     endStream,
	})
	for err == nil && len(block) > 0 {
		chunk = block[:min(len(block), http2DefaultFrameSize)]
		block = block[len(chunk):]
		err = p.fr.WriteContinuation(streamID, len(block) == 0, chunk)
	}
	return err
}

func (p *http2ClientPeer) writeConnect(streamID uint32) {
	p.t.Helper()
	p.writeHeaders(streamID, false,
		":method", "CONNECT",
		":protocol", "connect-ip",
		":scheme", "https",
		":authority", "proxy.example",
		":path", "/.well-known/masque/ip/*/*/",
		"capsule-protocol", "?1",
	)
}

func TestHTTP2ServerSettings(t *testing.T) {
	_, settings := newHTTP2ClientPeer(t, http.NotFoundHandler())
	require.Equal(t, []http2.Setting{
		{ID: http2.SettingMaxConcurrentStreams, Val: http2MaxConcurrentStreams},
		{ID: http2.SettingInitialWindowSize, Val: http2StreamWindow},
		{ID: http2.SettingMaxHeaderListSize, Val: http2MaxHeaderListSize},
		{ID: http2.SettingEnableConnectProtocol, Val: 1},
	}, settings)
}

func TestHTTP2ServerRoundTrip(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodConnect, r.Method)
		assert.Equal(t, "connect-ip", r.Header.Get(":protocol"))
		assert.Equal(t, "?1", r.Header.Get("Capsule-Protocol"))
		assert.Equal(t, "Basic dTpw", r.Header.Get("Authorization"))
		assert.Equal(t, 2, r.ProtoMajor)
		assert.Equal(t, "proxy.example", r.Host)
		assert.Equal(t, "/.well-known/masque/ip/*/*/", r.URL.Path)
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(http.StatusOK)
		assert.NoError(t, http.NewResponseController(w).Flush())
		_, err := io.Copy(w, r.Body)
		assert.NoError(t, err)
	})
	cc, err := newHTTP2ClientConn(serveHTTP2Pipe(t, handler), http2KeepAlivePeriod)
	require.NoError(t, err)
	defer cc.Close()

	pr, pw := io.Pipe()
	rsp, err := cc.RoundTrip(connectRequest(t, context.Background(), pr))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, rsp.StatusCode)
	require.Equal(t, "?1", rsp.Header.Get("Capsule-Protocol"))

	payload := make([]byte, 3*http2ConnectionWindow/2)
	rand.Read(payload)
	go func() {
		pw.Write(payload)
		pw.Close()
	}()
	echoed := sha256.New()
	n, err := io.Copy(echoed, rsp.Body)
	require.NoError(t, err)
	require.Equal(t, int64(len(payload)), n)
	require.Equal(t, sha256.Sum256(payload), [32]byte(echoed.Sum(nil)))
}

func TestHTTP2ServerStatus(t *testing.T) {
	p, _ := newHTTP2ClientPeer(t, http.NotFoundHandler())
	p.writeConnect(1)
	f := p.readFrame()
	require.IsType(t, &http2.MetaHeadersFrame{}, f)
	require.Equal(t, "404", f.(*http2.MetaHeadersFrame).PseudoValue("status"))
	var body []byte
	for {
		f = p.readFrame()
		require.IsType(t, &http2.DataFrame{}, f)
		body = append(body, f.(*http2.DataFrame).Data()...)
		if f.(*http2.DataFrame).StreamEnded() {
			break
		}
	}
	require.Equal(t, "404 page not found\n", string(body))
	f = p.readFrame()
	require.IsType(t, &http2.RSTStreamFrame{}, f)
	require.Equal(t, http2.ErrCodeNo, f.(*http2.RSTStreamFrame).ErrCode)
}

func TestHTTP2ServerMalformedRequests(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields []string
	}{
		{"no method", []string{":scheme", "https", ":path", "/", ":authority", "proxy.example"}},
		{"no path", []string{":method", "GET", ":scheme", "https", ":authority", "proxy.example"}},
		{"protocol without CONNECT", []string{":method", "GET", ":protocol", "connect-ip", ":scheme", "https", ":path", "/", ":authority", "proxy.example"}},
		{"bad content length", []string{":method", "GET", ":scheme", "https", ":path", "/", ":authority", "proxy.example", "content-length", "-1"}},
		{"two content lengths", []string{":method", "GET", ":scheme", "https", ":path", "/", ":authority", "proxy.example", "content-length", "1", "content-length", "2"}},
		{"header list over the limit", []string{":method", "GET", ":scheme", "https", ":path", "/", ":authority", "proxy.example", "a", strings.Repeat("a", http2MaxHeaderListSize/2), "b", strings.Repeat("b", http2MaxHeaderListSize/2)}},
		{"plain CONNECT with a path", []string{":method", "CONNECT", ":path", "/", ":authority", "proxy.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("the handler saw a malformed request")
			}))
			p.writeHeaders(1, false, tc.fields...)
			f := p.readFrame()
			require.IsType(t, &http2.RSTStreamFrame{}, f)
			require.Equal(t, http2.ErrCodeProtocol, f.(*http2.RSTStreamFrame).ErrCode)
		})
	}
}

func TestHTTP2ServerRefusesExtraStreams(t *testing.T) {
	release := make(chan struct{})
	var started sync.WaitGroup
	started.Add(http2MaxConcurrentStreams)
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started.Done()
		<-release
	}))
	defer close(release)
	for i := range http2MaxConcurrentStreams {
		p.writeConnect(uint32(2*i + 1))
	}
	started.Wait()
	p.writeConnect(2*http2MaxConcurrentStreams + 1)
	f := p.readFrame()
	require.IsType(t, &http2.RSTStreamFrame{}, f)
	require.Equal(t, uint32(2*http2MaxConcurrentStreams+1), f.Header().StreamID)
	require.Equal(t, http2.ErrCodeRefusedStream, f.(*http2.RSTStreamFrame).ErrCode)
}

func TestHTTP2ServerClientReset(t *testing.T) {
	readErr := make(chan error, 1)
	canceled := make(chan struct{})
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, err := r.Body.Read(make([]byte, 1))
		readErr <- err
		<-r.Context().Done()
		close(canceled)
	}))
	p.writeConnect(1)
	f := p.readFrame()
	require.Equal(t, "200", f.(*http2.MetaHeadersFrame).PseudoValue("status"))
	require.NoError(t, p.fr.WriteRSTStream(1, http2.ErrCodeCancel))
	select {
	case err := <-readErr:
		require.Equal(t, http2.StreamError{StreamID: 1, Code: http2.ErrCodeCancel}, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the body read did not fail after RST_STREAM")
	}
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("the request context was not canceled")
	}
}

func TestHTTP2ServerAnswersPings(t *testing.T) {
	p, _ := newHTTP2ClientPeer(t, http.NotFoundHandler())
	data := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}
	require.NoError(t, p.fr.WritePing(false, data))
	f := p.readFrame()
	require.IsType(t, &http2.PingFrame{}, f)
	require.True(t, f.(*http2.PingFrame).IsAck())
	require.Equal(t, data, f.(*http2.PingFrame).Data)
}

func TestHTTP2ServerRejectsOverflow(t *testing.T) {
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		<-r.Context().Done()
	}))
	p.writeConnect(1)
	p.readFrame()
	chunk := make([]byte, http2DefaultFrameSize)
	go func() {
		for range http2StreamWindow/len(chunk) + 1 {
			if p.fr.WriteData(1, false, chunk) != nil {
				return
			}
		}
	}()
	p.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.Copy(io.Discard, p.conn)
	require.NoError(t, err)
}

func TestHTTP2ServerBadPreface(t *testing.T) {
	conn := serveHTTP2Pipe(t, http.NotFoundHandler())
	_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := io.Copy(io.Discard, conn)
	require.NoError(t, err)
	require.Zero(t, n)
}

// readResponse reads the answer to a stream: its informational statuses, its
// headers, its body and the reset that may follow the end.
func (p *http2ClientPeer) readResponse(streamID uint32) (informational []string, headers *http2.MetaHeadersFrame, body []byte) {
	p.t.Helper()
	for {
		switch f := p.readFrame().(type) {
		case *http2.MetaHeadersFrame:
			require.Equal(p.t, streamID, f.StreamID)
			if status := f.PseudoValue("status"); status[0] == '1' {
				informational = append(informational, status)
				continue
			}
			require.Nil(p.t, headers, "a second header block")
			headers = f
			if f.StreamEnded() {
				return informational, headers, body
			}
		case *http2.DataFrame:
			body = append(body, f.Data()...)
			if f.StreamEnded() {
				require.NotNil(p.t, headers, "an answer without headers")
				return informational, headers, body
			}
		case *http2.RSTStreamFrame:
			p.t.Fatalf("the stream was reset with %v before its answer ended", f.ErrCode)
		}
	}
}

// Browsers split the cookies of a request (RFC 9113, 8.2.3); a handler that
// passes the request on over HTTP/1.1 needs them in one header.
func TestHTTP2ServerJoinsCookies(t *testing.T) {
	cookies := make(chan []string, 1)
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookies <- r.Header["Cookie"]
	}))
	p.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/", "cookie", "a=1", "cookie", "b=2")
	require.Equal(t, []string{"a=1; b=2"}, receive(t, cookies))
}

func TestHTTP2ServerInformationalStatus(t *testing.T) {
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</a.css>")
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusTeapot)
		io.WriteString(w, "body")
	}))
	p.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/")
	informational, headers, body := p.readResponse(1)
	require.Equal(t, []string{"103"}, informational)
	require.Equal(t, "418", headers.PseudoValue("status"))
	require.Equal(t, "body", string(body))
}

// A handler may leave a reader of the request body behind, as net/http's
// transport does when the answer comes before the end of the request.
func TestHTTP2ServerEndsBodyReadsWithTheStream(t *testing.T) {
	read := make(chan error, 1)
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		go func() {
			_, err := r.Body.Read(make([]byte, 1))
			read <- err
		}()
	}))
	p.writeHeaders(1, false, ":method", "POST", ":scheme", "https", ":authority", "proxy.example", ":path", "/")
	p.readResponse(1)
	select {
	case err := <-read:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the read outlived its stream")
	}
}

// An upload nobody reads gives its credit back to the connection when its
// stream ends, or a few of them would stop every later one.
func TestHTTP2ServerReturnsCreditOfUnreadBodies(t *testing.T) {
	answer := make(chan struct{})
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-answer }))
	defer close(answer)
	const upload = 1 << 20
	credit := http2ConnectionWindow
	ended, arrived := uint32(0), false
	read := func() {
		switch f := p.readFrame().(type) {
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				credit += int(f.Increment)
			}
		case *http2.DataFrame:
			if f.StreamEnded() {
				ended = f.StreamID
			}
		case *http2.PingFrame:
			arrived = true
		}
	}
	for i := range 3 * http2ConnectionWindow / upload {
		for credit < upload {
			read() // fails when no credit comes
		}
		id := uint32(2*i + 1)
		p.writeHeaders(id, false, ":method", "POST", ":scheme", "https", ":authority", "proxy.example", ":path", "/")
		for sent := 0; sent < upload; sent += 16 << 10 {
			require.NoError(t, p.fr.WriteData(id, sent+16<<10 >= upload, make([]byte, 16<<10)))
		}
		credit -= upload
		// The server answers the ping after it took the upload.
		require.NoError(t, p.fr.WritePing(false, [8]byte{}))
		for arrived = false; !arrived; {
			read()
		}
		select {
		case answer <- struct{}{}:
		case <-time.After(5 * time.Second):
			t.Fatal("the upload has no handler")
		}
		for ended != id {
			read()
		}
		require.Equal(t, http2ConnectionWindow, credit, "after upload %d", i)
	}
}

func TestHTTP2ServerHeadHasNoBody(t *testing.T) {
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "4")
		n, err := io.WriteString(w, "body")
		assert.NoError(t, err)
		assert.Equal(t, 4, n)
	}))
	p.writeHeaders(1, true, ":method", "HEAD", ":scheme", "https", ":authority", "proxy.example", ":path", "/")
	_, headers, body := p.readResponse(1)
	require.Equal(t, "200", headers.PseudoValue("status"))
	require.Empty(t, body)
}

// A handler that aborts resets its stream, and only its stream.
func TestHTTP2ServerHandlerAbort(t *testing.T) {
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/abort" {
			io.WriteString(w, "half of")
			panic(http.ErrAbortHandler)
		}
	}))
	p.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/abort")
	for {
		f := p.readFrame()
		if f, ok := f.(*http2.RSTStreamFrame); ok {
			require.Equal(t, http2.ErrCodeInternal, f.ErrCode)
			break
		}
		if f, ok := f.(*http2.DataFrame); ok {
			require.False(t, f.StreamEnded(), "the broken answer ended as a whole one")
		}
	}
	p.writeHeaders(3, true, ":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/")
	_, headers, _ := p.readResponse(3)
	require.Equal(t, "200", headers.PseudoValue("status"))
}

func TestHTTP2ServerContentLength(t *testing.T) {
	lengths := make(chan int64, 1)
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { lengths <- r.ContentLength }))
	for i, c := range []struct {
		header []string
		want   int64
	}{{[]string{"content-length", "4"}, 4}, {nil, -1}} {
		id := uint32(2*i + 1)
		p.writeHeaders(id, false, append([]string{":method", "POST", ":scheme", "https", ":authority", "proxy.example", ":path", "/"}, c.header...)...)
		require.Equal(t, c.want, receive(t, lengths))
		p.readResponse(id)
		require.IsType(t, &http2.RSTStreamFrame{}, p.readFrame())
	}
}

var postFields = []string{":method", "POST", ":scheme", "https", ":authority", "proxy.example", ":path", "/"}

func (p *http2ClientPeer) awaitReset(streamID uint32) http2.ErrCode {
	p.t.Helper()
	for {
		if f, ok := p.readFrame().(*http2.RSTStreamFrame); ok {
			require.Equal(p.t, streamID, f.StreamID)
			return f.ErrCode
		}
	}
}

func (p *http2ClientPeer) awaitPong() {
	p.t.Helper()
	require.NoError(p.t, p.fr.WritePing(false, [8]byte{1}))
	for {
		if f, ok := p.readFrame().(*http2.PingFrame); ok && f.IsAck() {
			return
		}
	}
}

// A body that is not as long as it says is malformed (RFC 9113, 8.1.1).
func TestHTTP2ServerContentLengthMismatch(t *testing.T) {
	for _, tc := range []struct {
		name string
		send func(p *http2ClientPeer)
	}{
		{"no body", func(p *http2ClientPeer) {
			p.writeHeaders(1, true, append(postFields, "content-length", "4")...)
		}},
		{"short", func(p *http2ClientPeer) {
			p.writeHeaders(1, false, append(postFields, "content-length", "4")...)
			require.NoError(t, p.fr.WriteData(1, true, []byte("abc")))
		}},
		{"short with trailers", func(p *http2ClientPeer) {
			p.writeHeaders(1, false, append(postFields, "content-length", "4")...)
			require.NoError(t, p.fr.WriteData(1, false, []byte("abc")))
			p.writeHeaders(1, true, "trailer", "a")
		}},
		{"long", func(p *http2ClientPeer) {
			p.writeHeaders(1, false, append(postFields, "content-length", "4")...)
			require.NoError(t, p.fr.WriteData(1, false, []byte("abcde")))
		}},
		{"none declared", func(p *http2ClientPeer) {
			p.writeHeaders(1, false, append(postFields, "content-length", "0")...)
			require.NoError(t, p.fr.WriteData(1, true, []byte("abcd")))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				_, err := io.ReadAll(r.Body)
				assert.Error(t, err)
				panic(http.ErrAbortHandler)
			}))
			tc.send(p)
			require.Equal(t, http2.ErrCodeProtocol, p.awaitReset(1))
			p.awaitPong()
		})
	}
}

// Padding is nobody's to read, so its credit must not wait for a reader. The
// client sends more of it than either window holds, so credit that is announced
// but not granted ends the connection.
func TestHTTP2ServerReturnsCreditOfPadding(t *testing.T) {
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { io.ReadAll(r.Body) }))
	p.writeHeaders(1, false, postFields...)
	padding := make([]byte, 255)
	const frame = 256 // with the byte that holds the length of the padding
	window := map[uint32]int64{0: http2ConnectionWindow, 1: http2StreamWindow}
	for sent := 0; sent <= http2ConnectionWindow+http2WindowUpdateSize; sent += frame {
		for window[0] < frame || window[1] < frame {
			if f, ok := p.readFrame().(*http2.WindowUpdateFrame); ok {
				require.EqualValues(t, http2WindowUpdateSize, f.Increment)
				window[f.StreamID] += int64(f.Increment)
			}
		}
		require.NoError(t, p.fr.WriteDataPadded(1, false, nil, padding))
		window[0] -= frame
		window[1] -= frame
	}
	p.awaitPong()
}

// Credit of a stream is of no use after its reset; that of the connection is.
func TestHTTP2ServerReturnsNoCreditToAStreamItReset(t *testing.T) {
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-resume
		io.Copy(io.Discard, r.Body)
	}))
	defer release()
	p.writeHeaders(1, false, append(postFields, "content-length", strconv.Itoa(http2WindowUpdateSize))...)
	for range http2WindowUpdateSize / http2DefaultFrameSize {
		require.NoError(t, p.fr.WriteData(1, false, make([]byte, http2DefaultFrameSize)))
	}
	require.NoError(t, p.fr.WriteData(1, false, []byte("too much")))
	require.Equal(t, http2.ErrCodeProtocol, p.awaitReset(1))
	release()
	for connection := int64(0); connection < http2WindowUpdateSize; {
		if f, ok := p.readFrame().(*http2.WindowUpdateFrame); ok {
			require.Zero(t, f.StreamID)
			connection += int64(f.Increment)
		}
	}
	p.writeHeaders(3, true, ":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/")
	for {
		f := p.readFrame()
		if update, ok := f.(*http2.WindowUpdateFrame); ok {
			require.Zero(t, update.StreamID)
		}
		if headers, ok := f.(*http2.MetaHeadersFrame); ok {
			require.EqualValues(t, 3, headers.StreamID)
			return
		}
	}
}

// Trailers may be under way when the server ends a stream before the client.
func TestHTTP2ServerIgnoresLateTrailers(t *testing.T) {
	t.Run("answered", func(t *testing.T) {
		p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		p.writeHeaders(1, false, postFields...)
		require.Equal(t, http2.ErrCodeNo, p.awaitReset(1))
		p.writeHeaders(1, true, "trailer", "a")
		p.awaitPong()
		// Once only: the stream has ended now.
		p.writeHeaders(1, true, "trailer", "a")
		_, err := p.fr.ReadFrame()
		require.Error(t, err)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
	})
	t.Run("refused by the framer", func(t *testing.T) {
		p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		p.writeHeaders(1, false, append(postFields, "Upper", "a")...)
		require.Equal(t, http2.ErrCodeProtocol, p.awaitReset(1))
		p.writeHeaders(1, true, "trailer", "a")
		p.awaitPong()
	})
	t.Run("malformed", func(t *testing.T) {
		p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		p.writeHeaders(1, false, append(postFields, "content-length", "-1")...)
		require.Equal(t, http2.ErrCodeProtocol, p.awaitReset(1))
		p.writeHeaders(1, true, "trailer", "a")
		p.awaitPong()
	})
	// A client that keeps to the limit has no more uploads under way than that,
	// however many were cut short before.
	t.Run("as many as may be open", func(t *testing.T) {
		p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		id := uint32(1)
		for range 2 {
			first := id
			for ; id < first+2*http2MaxConcurrentStreams; id += 2 {
				p.writeHeaders(id, false, postFields...)
			}
			for ended := 0; ended < http2MaxConcurrentStreams; {
				if f, ok := p.readFrame().(*http2.RSTStreamFrame); ok {
					require.Equal(t, http2.ErrCodeNo, f.ErrCode)
					ended++
				}
			}
		}
		for late := id - 2*http2MaxConcurrentStreams; late < id; late += 2 {
			p.writeHeaders(late, true, "trailer", "a")
		}
		p.awaitPong()
	})
}

// blockedConn stops taking what the server writes.
type blockedConn struct {
	net.Conn
	blocked atomic.Bool
	release chan struct{}
}

func (c *blockedConn) Write(p []byte) (int, error) {
	if c.blocked.Load() {
		<-c.release
	}
	return c.Conn.Write(p)
}

// A client that takes no answers gets no credit for uploads either: the window
// opens with the update that says so.
func TestHTTP2ServerCreditWaitsForTheWriter(t *testing.T) {
	client, server := tcpPipe(t)
	conn := &blockedConn{Conn: server, release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		serveHTTP2(context.Background(), conn, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }), nil)
		close(done)
	}()
	var release sync.Once
	t.Cleanup(func() {
		client.Close()
		release.Do(func() { close(conn.release) })
		<-done
	})
	p, _ := newHTTP2ClientPeerOn(t, client)
	p.awaitPong()
	conn.blocked.Store(true)
	client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	var err error
	sent := 0
	for id := uint32(1); err == nil && sent <= 2*http2ConnectionWindow; id += 2 {
		if err = p.tryWriteHeaders(id, false, postFields...); err != nil {
			break
		}
		for range 2 * http2WindowUpdateSize / http2DefaultFrameSize {
			if err = p.fr.WriteData(id, false, make([]byte, http2DefaultFrameSize)); err != nil {
				break
			}
			sent += http2DefaultFrameSize
		}
		if err == nil {
			err = p.fr.WriteRSTStream(id, http2.ErrCodeCancel)
		}
	}
	// The sockets may hold all of it before the server has read past the window.
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	for err == nil {
		_, err = p.fr.ReadFrame()
	}
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded, "the server took %d bytes on a window of %d", sent, http2ConnectionWindow)
}

func TestHTTP2ServerStatusWithoutABody(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotModified} {
		p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			w.WriteHeader(http.StatusOK) // too late, as in net/http
			_, err := io.WriteString(w, "body")
			assert.ErrorIs(t, err, http.ErrBodyNotAllowed)
		}))
		p.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/")
		_, headers, body := p.readResponse(1)
		require.Equal(t, strconv.Itoa(status), headers.PseudoValue("status"))
		require.Empty(t, body)
	}
}

// Headers of HTTP/1.1 connections mean nothing over HTTP/2. As nginx 1.26 does, the
// server answers and forgets them, so none of them reaches a site.
func TestHTTP2ServerDropsConnectionHeaders(t *testing.T) {
	got := make(chan http.Header, 1)
	p, _ := newHTTP2ClientPeer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.Header }))
	p.writeHeaders(1, true, ":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/",
		"connection", "upgrade", "upgrade", "websocket", "proxy-connection", "a", "keep-alive", "a", "transfer-encoding", "chunked", "te", "gzip", "a", "b")
	_, headers, _ := p.readResponse(1)
	require.Equal(t, "200", headers.PseudoValue("status"))
	require.Equal(t, http.Header{"A": {"b"}}, <-got)

	p.writeHeaders(3, true, ":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/", "te", "trailers")
	p.readResponse(3)
	require.Equal(t, http.Header{"Te": {"trailers"}}, <-got)
}
