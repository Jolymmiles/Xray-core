package masque

import (
	"bufio"
	"bytes"
	"context"
	go_errors "errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/masque/connectip"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	http2MaxConcurrentStreams = 100
	http2HandshakeTimeout     = 10 * time.Second
	http2DefaultHeaderTable   = 4096
)

var (
	errHTTP2BadPreface        = go_errors.New("http2: invalid connection preface")
	errHTTP2BadRequest        = go_errors.New("http2: malformed request")
	errHTTP2StreamClosed      = go_errors.New("http2: stream closed")
	errHTTP2Stalled           = go_errors.New("http2: the client takes nothing of the answer")
	errHTTP2RequestBodyClosed = go_errors.New("http2: request body closed")
)

type connAddrsKey struct{}

// tunnelCongestionKey holds a func() that gives a connection over HTTP/3 the
// congestion control of a tunnel.
type tunnelCongestionKey struct{}

type connAddrs struct {
	local  net.Addr
	remote net.Addr
}

type http2ServerConn struct {
	conn    net.Conn
	handler http.Handler
	ctx     context.Context
	cancel  context.CancelFunc

	wmu  sync.Mutex
	bw   *bufio.Writer
	fr   *http2.Framer
	hbuf bytes.Buffer
	henc *hpack.Encoder

	lastFrame atomic.Int64

	// Visitors of a masquerade are left as nginx leaves them: without a PING, and
	// after idle has run out. Whoever has opened a tunnel is a user, whose
	// connection is kept alive.
	site        bool
	user        atomic.Bool
	greeted     atomic.Bool // the preface has come
	idleTimeout func() time.Duration
	idle        *visitorIdle // nil without a masquerade
	visitor     *visitorConn // the same, or nil if conn does not run over one

	mu              sync.Mutex
	cond            sync.Cond
	err             error
	maxFrameSize    uint32
	initialWindow   int64
	connSendWindow  int64
	connRecvWindow  int64
	connRecvUnacked int64
	streams         map[uint32]*http2ServerStream
	lastStreamID    uint32
	cutShort        []uint32 // streams ended before the client ended them, the latest ones
}

type http2ServerStream struct {
	c      *http2ServerConn
	id     uint32
	ctx    context.Context
	cancel context.CancelFunc
	header http.Header
	out    *connectip.StreamBuffer
	sent   chan struct{}

	sendWindow    int64
	recvWindow    int64
	recvUnacked   int64
	recv          bytes.Buffer
	recvEnd       bool
	bodyLeft      int64 // what Content-Length still promises, or -1
	head          bool  // the request was a HEAD
	wroteHeader   bool
	headersOnly   bool                  // the answer ended with its headers
	connect       bool                  // the request was a CONNECT
	tunnel        bool                  // and the answer opened it
	protocolError bool                  // the reset of the stream names one, not one of the server
	openBody      bool                  // the header did not end the request
	notAllowed    bool                  // the answer is the 405 of nginx
	order         *hysteria.AnswerOrder // nil without a masquerade
	stalled       bool                  // the visitor took nothing for stallTimeout
	sentEnd       bool
	resetErr      error
}

// serveHTTP2 serves one connection. idleTimeout is nil without a masquerade.
func serveHTTP2(ctx context.Context, conn net.Conn, handler http.Handler, idleTimeout func() time.Duration) {
	ctx, cancel := context.WithCancel(ctx)
	c := &http2ServerConn{
		conn:           conn,
		handler:        handler,
		ctx:            context.WithValue(ctx, connAddrsKey{}, connAddrs{local: conn.LocalAddr(), remote: conn.RemoteAddr()}),
		cancel:         cancel,
		site:           idleTimeout != nil,
		idleTimeout:    idleTimeout,
		maxFrameSize:   http2DefaultFrameSize,
		initialWindow:  http2DefaultWindow,
		connSendWindow: http2DefaultWindow,
		connRecvWindow: http2ConnectionWindow,
		streams:        make(map[uint32]*http2ServerStream),
	}
	c.cond.L = &c.mu
	c.bw = bufio.NewWriter(conn)
	c.henc = hpack.NewEncoder(&c.hbuf)
	c.henc.SetMaxDynamicTableSizeLimit(0)
	c.lastFrame.Store(time.Now().UnixNano())

	br := bufio.NewReader(conn)
	c.fr = http2.NewFramer(c.bw, br)
	c.fr.SetMaxReadFrameSize(http2DefaultFrameSize)
	c.fr.ReadMetaHeaders = hpack.NewDecoder(http2DefaultHeaderTable, nil)
	c.fr.MaxHeaderListSize = http2MaxHeaderListSize
	caddy := c.site && c.siteIsCaddy()
	if c.site {
		// Web servers do not wait for the client to speak first. Caddy has the
		// window of the connection wait for the preface.
		if err := c.greet(true, !caddy); err != nil {
			c.fail(err)
			return
		}
		c.visitor = visitorConnOf(conn)
		idle := newVisitorIdle(func(asked bool) time.Duration {
			switch {
			case !c.siteIsCaddy() && !asked:
				return firstRequestTimeout
			case c.siteIsCaddy() && !c.greeted.Load():
				return caddyPrefaceTimeout
			}
			return idleTimeout()
		}, func() {
			if c.greeted.Load() || !c.siteIsCaddy() {
				c.sayGoodbye(http2.ErrCodeNo)
			}
			c.fail(errHTTP2IdleTimeout)
		})
		defer idle.stop()
		c.mu.Lock()
		c.idle = idle
		c.mu.Unlock()
	} else {
		conn.SetReadDeadline(time.Now().Add(http2HandshakeTimeout))
	}
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(br, preface); err != nil || string(preface) != http2.ClientPreface {
		if err == nil && c.site && !c.siteIsCaddy() {
			c.sayGoodbye(http2.ErrCodeProtocol)
		}
		c.fail(errHTTP2BadPreface)
		return
	}
	conn.SetReadDeadline(time.Time{})
	if !c.site || caddy {
		if err := c.greet(!c.site, true); err != nil {
			c.fail(err)
			return
		}
	}
	if c.greeted.Store(true); c.site && c.siteIsCaddy() {
		c.idle.mu.Lock()
		c.idle.restart()
		c.idle.mu.Unlock()
	}
	go c.keepAlive()
	c.readLoop()
}

// greet writes the first frames of the server.
func (c *http2ServerConn) greet(settings, window bool) error {
	return c.write(func(fr *http2.Framer) error {
		if settings {
			if err := fr.WriteSettings(
				http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: http2MaxConcurrentStreams},
				http2.Setting{ID: http2.SettingInitialWindowSize, Val: http2StreamWindow},
				http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: http2MaxHeaderListSize},
				http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1},
			); err != nil {
				return err
			}
		}
		if !window {
			return nil
		}
		return fr.WriteWindowUpdate(0, http2ConnectionWindow-http2DefaultWindow)
	})
}

func (c *http2ServerConn) siteIsCaddy() bool {
	return c.idleTimeout() == caddyIdleTimeout
}

// sayGoodbye tells a visitor of a masquerade why the connection ends, as web
// servers do.
func (c *http2ServerConn) sayGoodbye(code http2.ErrCode) {
	if !c.site || c.user.Load() {
		return
	}
	c.mu.Lock()
	last := c.lastStreamID
	c.mu.Unlock()
	c.write(func(fr *http2.Framer) error {
		return fr.WriteGoAway(last, code, nil)
	})
}

// failRead ends the connection for what the client sent, or did not.
func (c *http2ServerConn) failRead(err error) {
	var connErr http2.ConnectionError
	switch {
	case go_errors.As(err, &connErr):
		c.sayGoodbye(http2.ErrCode(connErr))
	case go_errors.Is(err, http2.ErrFrameTooLarge):
		c.sayGoodbye(http2.ErrCodeFrameSize)
	}
	c.fail(err)
}

func (c *http2ServerConn) write(f func(*http2.Framer) error) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := f(c.fr); err != nil {
		return err
	}
	return c.bw.Flush()
}

func (c *http2ServerConn) fail(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	streams := slices.Collect(maps.Values(c.streams))
	idle := c.idle
	c.cond.Broadcast()
	c.mu.Unlock()
	if idle != nil {
		idle.stop()
	}
	for _, st := range streams {
		st.out.CloseWithError(err)
		st.cancel()
	}
	c.cancel()
	c.conn.Close()
}

func (c *http2ServerConn) keepAlive() {
	ticker := time.NewTicker(http2KeepAlivePeriod)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
		}
		if c.site && !c.user.Load() {
			continue
		}
		idle := time.Since(time.Unix(0, c.lastFrame.Load()))
		if idle >= http2IdleTimeout {
			c.fail(errHTTP2IdleTimeout)
			return
		}
		if idle >= http2KeepAlivePeriod {
			go c.write(func(fr *http2.Framer) error {
				return fr.WritePing(false, [8]byte{})
			})
		}
	}
}

func (c *http2ServerConn) readLoop() {
	for {
		fh, err := c.fr.ReadFrameHeader()
		var f http2.Frame
		if err == nil {
			f, err = c.fr.ReadFrameForHeader(fh)
		}
		if err != nil {
			var streamErr http2.StreamError
			if go_errors.As(err, &streamErr) {
				if fh.Type == http2.FrameHeaders && c.site {
					c.lastFrame.Store(time.Now().UnixNano())
					if handled, err := c.handleMalformed(fh); err != nil {
						c.failRead(err)
						return
					} else if handled {
						continue
					}
				}
				if err := c.resetStream(streamErr); err != nil {
					c.fail(err)
					return
				}
				continue
			}
			c.failRead(err)
			return
		}
		c.lastFrame.Store(time.Now().UnixNano())
		if err := c.handleFrame(f); err != nil {
			c.failRead(err)
			return
		}
	}
}

func (c *http2ServerConn) handleFrame(f http2.Frame) error {
	switch f := f.(type) {
	case *http2.SettingsFrame:
		if f.IsAck() {
			return nil
		}
		if err := c.applySettings(f); err != nil {
			return err
		}
		return c.write((*http2.Framer).WriteSettingsAck)
	case *http2.PingFrame:
		if f.IsAck() {
			return nil
		}
		return c.write(func(fr *http2.Framer) error {
			return fr.WritePing(true, f.Data)
		})
	case *http2.WindowUpdateFrame:
		return c.handleWindowUpdate(f)
	case *http2.MetaHeadersFrame:
		return c.handleHeaders(f)
	case *http2.DataFrame:
		return c.handleData(f)
	case *http2.RSTStreamFrame:
		c.abortStream(f.StreamID, http2.StreamError{StreamID: f.StreamID, Code: f.ErrCode}, false)
	case *http2.PushPromiseFrame:
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	return nil
}

func (c *http2ServerConn) applySettings(f *http2.SettingsFrame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.cond.Broadcast()
	return f.ForeachSetting(func(s http2.Setting) error {
		if err := s.Valid(); err != nil {
			return err
		}
		switch s.ID {
		case http2.SettingMaxFrameSize:
			c.maxFrameSize = s.Val
		case http2.SettingInitialWindowSize:
			delta := int64(s.Val) - c.initialWindow
			c.initialWindow = int64(s.Val)
			for _, st := range c.streams {
				st.sendWindow += delta
				if st.sendWindow > math.MaxInt32 {
					return http2.ConnectionError(http2.ErrCodeFlowControl)
				}
			}
		}
		return nil
	})
}

func (c *http2ServerConn) handleWindowUpdate(f *http2.WindowUpdateFrame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if f.StreamID == 0 {
		c.connSendWindow += int64(f.Increment)
		if c.connSendWindow > math.MaxInt32 {
			return http2.ConnectionError(http2.ErrCodeFlowControl)
		}
	} else if st := c.streams[f.StreamID]; st != nil {
		st.sendWindow += int64(f.Increment)
		if st.sendWindow > math.MaxInt32 {
			return http2.ConnectionError(http2.ErrCodeFlowControl)
		}
	}
	c.cond.Broadcast()
	return nil
}

func (c *http2ServerConn) handleHeaders(f *http2.MetaHeadersFrame) error {
	c.mu.Lock()
	if st := c.streams[f.StreamID]; st != nil {
		if !f.StreamEnded() {
			c.mu.Unlock()
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		if st.resetErr == nil && st.bodyLeft > 0 {
			c.mu.Unlock()
			return c.resetStream(http2.StreamError{StreamID: st.id, Code: http2.ErrCodeProtocol})
		}
		st.recvEnd = true
		c.cond.Broadcast()
		c.mu.Unlock()
		return nil
	}
	if i := slices.Index(c.cutShort, f.StreamID); i >= 0 {
		if f.StreamEnded() {
			c.cutShort = slices.Delete(c.cutShort, i, i+1)
		}
		c.mu.Unlock()
		return nil
	}
	if f.StreamID%2 == 0 || f.StreamID <= c.lastStreamID {
		c.mu.Unlock()
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	return c.openStream(f.StreamID, f.StreamEnded(), f)
}

// handleMalformed takes a request that did not get past the framer. It reports
// false if there is none that could be answered.
func (c *http2ServerConn) handleMalformed(fh http2.FrameHeader) (bool, error) {
	c.mu.Lock()
	if fh.StreamID%2 == 0 || fh.StreamID <= c.lastStreamID {
		c.mu.Unlock()
		return false, nil
	}
	return true, c.openStream(fh.StreamID, fh.Flags.Has(http2.FlagHeadersEndStream), nil)
}

// openStream is called with c.mu held, and unlocks it. f is nil if the framer
// has refused the header.
func (c *http2ServerConn) openStream(id uint32, ended bool, f *http2.MetaHeadersFrame) error {
	if c.idle != nil && !c.idle.begin() {
		c.idle.end()
		c.mu.Unlock()
		return nil // the GOAWAY says that this stream was not looked at
	}
	c.lastStreamID = id
	code := http2.ErrCodeRefusedStream
	refused := len(c.streams) >= http2MaxConcurrentStreams
	var req *http.Request
	var serve http.HandlerFunc
	if !refused {
		err := errHTTP2BadRequest
		if f != nil {
			req, err = newHTTP2Request(f)
		}
		if serve = c.refusal(f, req); serve == nil && err != nil {
			code, refused = http2.ErrCodeProtocol, true
		}
	}
	if refused && !ended {
		c.cut(id)
	}
	c.mu.Unlock()

	if refused {
		if c.idle != nil {
			c.idle.end()
		}
		return c.write(func(fr *http2.Framer) error {
			return fr.WriteRSTStream(id, code)
		})
	}
	if req == nil {
		req = &http.Request{Method: http.MethodGet, URL: &url.URL{}, Header: make(http.Header), ContentLength: -1}
		if f != nil && f.PseudoValue("method") == http.MethodHead {
			req.Method = http.MethodHead
		}
	}

	ctx, cancel := context.WithCancel(c.ctx)
	st := &http2ServerStream{
		c:          c,
		id:         id,
		ctx:        ctx,
		cancel:     cancel,
		header:     make(http.Header),
		out:        connectip.NewStreamBuffer(),
		sent:       make(chan struct{}),
		recvWindow: http2StreamWindow,
		recvEnd:    ended,
		openBody:   !ended,
		bodyLeft:   req.ContentLength,
	}
	if c.site {
		ctx, st.order = hysteria.WithAnswerOrder(ctx)
	}
	req = req.WithContext(ctx)
	req.RemoteAddr = c.conn.RemoteAddr().String()
	req.TLS = connectionState(c.conn)
	if st.recvEnd {
		req.Body = http.NoBody
		req.ContentLength = 0
	} else {
		req.Body = &http2RequestBody{st: st}
	}

	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		cancel()
		if c.idle != nil {
			c.idle.end()
		}
		return err
	}
	st.sendWindow = c.initialWindow
	c.streams[id] = st
	c.mu.Unlock()

	if serve == nil {
		serve = c.handler.ServeHTTP
	}
	go c.serveStream(st, req, serve)
	return nil
}

// refusal returns the handler of a request that some web server refuses with a
// page, or nil for any other. req is nil if the header is malformed for Go as
// well; f is nil if its fields are not known.
func (c *http2ServerConn) refusal(f *http2.MetaHeadersFrame, req *http.Request) http.HandlerFunc {
	l, ok := c.handler.(*Listener)
	if !c.site || !ok {
		return nil
	}
	var fields []hysteria.HeaderField
	if f != nil {
		for _, hf := range f.Fields {
			fields = append(fields, hysteria.HeaderField{Name: hf.Name, Value: hf.Value})
		}
	}
	connection := hysteria.ConnectionField(fields)
	if req != nil && (req.Method == http.MethodConnect || connection == "" && !hysteria.RefusedByNginx(fields)) {
		return nil
	}
	return func(w http.ResponseWriter, r *http.Request) {
		served, server := l.refuse(r.Context(), w, fields, r.RemoteAddr, r.TLS)
		switch {
		case served:
		case req == nil:
			w.(*http2ResponseWriter).st.protocolError = true
			panic(http.ErrAbortHandler)
		case connection != "" && (server == "" || strings.HasPrefix(server, "Caddy")):
			// So does every server in Go, which names itself no more than this.
			reason := fmt.Sprintf("request header %q is not valid in HTTP/2", connection)
			if connection == "Te" {
				reason = `request header "TE" may only be "trailers" in HTTP/2`
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(reason)+1))
			w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
			http.Error(w, reason, http.StatusBadRequest)
		default:
			l.ServeHTTP(w, r)
		}
	}
}

// cut notes, with c.mu held, that frames of the stream may still be under way.
func (c *http2ServerConn) cut(id uint32) {
	if len(c.cutShort) == http2MaxConcurrentStreams {
		c.cutShort = slices.Delete(c.cutShort, 0, 1)
	}
	c.cutShort = append(c.cutShort, id)
}

func newHTTP2Request(f *http2.MetaHeadersFrame) (*http.Request, error) {
	if f.Truncated {
		return nil, errHTTP2BadRequest
	}
	method := f.PseudoValue("method")
	scheme := f.PseudoValue("scheme")
	authority := f.PseudoValue("authority")
	path := f.PseudoValue("path")
	protocol := f.PseudoValue("protocol")
	if method == "" || (protocol != "" && method != http.MethodConnect) {
		return nil, errHTTP2BadRequest
	}
	var u *url.URL
	if method == http.MethodConnect && protocol == "" {
		if authority == "" || path != "" || scheme != "" {
			return nil, errHTTP2BadRequest
		}
		u = &url.URL{Host: authority}
	} else {
		if path == "" || scheme == "" {
			return nil, errHTTP2BadRequest
		}
		var err error
		if u, err = url.ParseRequestURI(path); err != nil {
			return nil, errHTTP2BadRequest
		}
	}
	header := make(http.Header)
	for _, hf := range f.RegularFields() {
		switch hf.Name {
		case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
			continue // malformed by RFC 9113, 8.2.2, but nginx 1.26 answers it
		case "te":
			if hf.Value != "trailers" {
				continue
			}
		}
		header.Add(hf.Name, hf.Value)
	}
	contentLength := int64(-1)
	if values := header["Content-Length"]; len(values) > 0 {
		n, err := strconv.ParseUint(values[0], 10, 63)
		if err != nil || len(values) > 1 {
			return nil, errHTTP2BadRequest
		}
		contentLength = int64(n)
		if n > 0 && f.StreamEnded() {
			return nil, errHTTP2BadRequest // RFC 9113, 8.1.1
		}
	}
	if cookies := header["Cookie"]; len(cookies) > 1 {
		header.Set("Cookie", strings.Join(cookies, "; "))
	}
	if protocol != "" {
		header.Set(":protocol", protocol)
	}
	if authority == "" {
		authority = header.Get("Host")
	}
	return &http.Request{
		Method:     method,
		URL:        u,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		Header:     header,
		Host:       authority,
		RequestURI: path,

		ContentLength: contentLength,
	}, nil
}

func (c *http2ServerConn) handleData(f *http2.DataFrame) error {
	size := int64(f.Length)
	c.mu.Lock()
	c.connRecvWindow -= size
	if c.connRecvWindow < 0 {
		c.mu.Unlock()
		return http2.ConnectionError(http2.ErrCodeFlowControl)
	}
	st := c.streams[f.StreamID]
	open := st != nil && st.resetErr == nil && !st.recvEnd
	malformed := false
	if open && st.bodyLeft >= 0 {
		st.bodyLeft -= int64(len(f.Data()))
		malformed = st.bodyLeft < 0 || f.StreamEnded() && st.bodyLeft > 0
	}
	if !open || malformed {
		idle := st == nil && f.StreamID > c.lastStreamID
		if i := slices.Index(c.cutShort, f.StreamID); i >= 0 && f.StreamEnded() {
			c.cutShort = slices.Delete(c.cutShort, i, i+1)
		}
		c.connRecvWindow += size
		c.mu.Unlock()
		if idle {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		if malformed {
			if err := c.resetStream(http2.StreamError{StreamID: f.StreamID, Code: http2.ErrCodeProtocol}); err != nil {
				return err
			}
		}
		if size == 0 {
			return nil
		}
		return c.write(func(fr *http2.Framer) error {
			return fr.WriteWindowUpdate(0, uint32(size))
		})
	}
	st.recvWindow -= size
	if st.recvWindow < 0 {
		c.mu.Unlock()
		return http2.ConnectionError(http2.ErrCodeFlowControl)
	}
	st.recv.Write(f.Data())
	padding := size - int64(len(f.Data()))
	st.recvUnacked += padding
	c.connRecvUnacked += padding
	if f.StreamEnded() {
		st.recvEnd = true
	}
	streamUpdate, connUpdate := c.takeCredit(st) // of padding, which no reader returns
	c.cond.Broadcast()
	c.mu.Unlock()
	return c.returnCredit(st, streamUpdate, connUpdate)
}

// takeCredit returns, with c.mu held, the updates that are due for what was
// read. The caller passes them to returnCredit. st is nil for a stream that has
// ended.
func (c *http2ServerConn) takeCredit(st *http2ServerStream) (streamUpdate, connUpdate int64) {
	if st != nil && st.recvUnacked >= http2WindowUpdateSize && !st.recvEnd {
		streamUpdate = st.recvUnacked
		st.recvUnacked = 0
	}
	if c.connRecvUnacked >= http2WindowUpdateSize {
		connUpdate = c.connRecvUnacked
		c.connRecvUnacked = 0
	}
	return streamUpdate, connUpdate
}

// returnCredit writes the updates. The windows open only when it is their turn
// to be written, or a client that takes no answers could send without end.
func (c *http2ServerConn) returnCredit(st *http2ServerStream, streamUpdate, connUpdate int64) error {
	if streamUpdate == 0 && connUpdate == 0 {
		return nil
	}
	return c.write(func(fr *http2.Framer) error {
		c.mu.Lock()
		c.connRecvWindow += connUpdate
		if st != nil {
			if c.streams[st.id] != st || st.resetErr != nil || st.recvEnd {
				streamUpdate = 0 // the stream ended while the update waited
			}
			st.recvWindow += streamUpdate
		}
		c.mu.Unlock()
		if connUpdate > 0 {
			if err := fr.WriteWindowUpdate(0, uint32(connUpdate)); err != nil {
				return err
			}
		}
		if streamUpdate > 0 {
			return fr.WriteWindowUpdate(st.id, uint32(streamUpdate))
		}
		return nil
	})
}

func (c *http2ServerConn) resetStream(streamErr http2.StreamError) error {
	c.mu.Lock()
	if streamErr.StreamID%2 == 1 && streamErr.StreamID > c.lastStreamID {
		// Its headers did not get past the framer.
		c.lastStreamID = streamErr.StreamID
		c.cut(streamErr.StreamID)
	}
	c.mu.Unlock()
	c.abortStream(streamErr.StreamID, streamErr, false)
	return c.write(func(fr *http2.Framer) error {
		return fr.WriteRSTStream(streamErr.StreamID, streamErr.Code)
	})
}

func (c *http2ServerConn) abortStream(id uint32, err error, reset bool) {
	c.mu.Lock()
	st := c.streams[id]
	if st == nil || st.resetErr != nil {
		c.mu.Unlock()
		return
	}
	st.resetErr = err
	c.cond.Broadcast()
	c.mu.Unlock()
	st.out.CloseWithError(err)
	st.cancel()
	if reset {
		go c.write(func(fr *http2.Framer) error {
			return fr.WriteRSTStream(id, http2.ErrCodeCancel)
		})
	}
}

func (c *http2ServerConn) serveStream(st *http2ServerStream, req *http.Request, serve http.HandlerFunc) {
	st.head = req.Method == http.MethodHead
	st.connect = req.Method == http.MethodConnect
	go st.sendLoop()
	aborted := c.runHandler(serve, &http2ResponseWriter{st: st}, req)
	if !aborted {
		st.writeHeader(http.StatusOK)
	}
	st.out.Close()
	<-st.sent // what an aborted handler wrote as well

	c.mu.Lock()
	// Unless the client ended the stream already, or the headers the answer.
	aborted = (aborted || st.stalled) && st.resetErr == nil && !st.headersOnly
	code := http2.ErrCodeInternal
	if st.stalled || st.protocolError {
		code = http2.ErrCodeProtocol // as nginx
	}
	finish := !aborted && st.resetErr == nil && !st.sentEnd && c.err == nil
	// nginx refuses the method for a file as soon as it has the header.
	refuse := finish && (!st.recvEnd || st.openBody && st.notAllowed)
	st.sentEnd = true
	if st.resetErr == nil {
		st.resetErr = errHTTP2StreamClosed // ends a read of the body the handler left behind
	}
	delete(c.streams, st.id)
	if c.idle != nil {
		c.idle.end()
	}
	if !st.recvEnd {
		c.cut(st.id)
	}
	// What nobody read goes back to the window the other streams share.
	c.connRecvUnacked += int64(st.recv.Len())
	st.recv = bytes.Buffer{}
	_, connUpdate := c.takeCredit(nil)
	failed := c.err != nil
	c.cond.Broadcast()
	c.mu.Unlock()
	st.cancel()

	if failed {
		return
	}
	if aborted {
		if err := c.write(func(fr *http2.Framer) error {
			return fr.WriteRSTStream(st.id, code)
		}); err != nil {
			c.fail(err)
			return
		}
	}
	if err := c.returnCredit(nil, 0, connUpdate); err != nil {
		c.fail(err)
		return
	}
	if finish {
		trailers := st.trailers()
		if err := c.write(func(fr *http2.Framer) error {
			var err error
			switch {
			case st.headersOnly:
			case len(trailers) > 0:
				err = c.writeHeaderBlock(fr, st.id, 0, sortedFields(trailers), true)
			default:
				err = fr.WriteData(st.id, true, nil)
			}
			if err != nil {
				return err
			}
			if refuse {
				return fr.WriteRSTStream(st.id, http2.ErrCodeNo)
			}
			return nil
		}); err != nil {
			c.fail(err)
		}
	}
}

// runHandler reports whether the handler gave up its answer. A handler ends it
// with http.ErrAbortHandler; any other panic is a bug, but only of this stream.
func (c *http2ServerConn) runHandler(serve http.HandlerFunc, w http.ResponseWriter, req *http.Request) (aborted bool) {
	defer func() {
		if p := recover(); p != nil {
			aborted = true
			if p != http.ErrAbortHandler {
				xerrors.LogError(c.ctx, "MASQUE: panic serving ", req.RemoteAddr, ": ", p, "\n", string(debug.Stack()))
			}
		}
	}()
	serve(w, req)
	return false
}

func (st *http2ServerStream) writeHeader(code int) {
	c := st.c
	c.mu.Lock()
	if st.wroteHeader || st.resetErr != nil || c.err != nil {
		c.mu.Unlock()
		return
	}
	st.wroteHeader = code >= http.StatusOK
	st.tunnel = st.connect && code >= http.StatusOK && code < http.StatusMultipleChoices
	if st.tunnel {
		c.user.Store(true)
		if c.idle != nil {
			c.idle.stop()
		}
		if c.visitor != nil {
			c.visitor.open()
		}
	}
	st.headersOnly = st.wroteHeader && (st.head || !bodyAllowed(code))
	header := st.header.Clone()
	c.mu.Unlock()
	maps.DeleteFunc(header, func(k string, _ []string) bool {
		return strings.HasPrefix(k, http.TrailerPrefix) // follows the body
	})
	fields := sortedFields(header)
	if st.order != nil {
		fields = st.order.Fields(header, 2)
		st.notAllowed = code == http.StatusMethodNotAllowed && strings.HasPrefix(header.Get("Server"), "nginx")
	}

	if err := c.write(func(fr *http2.Framer) error {
		return c.writeHeaderBlock(fr, st.id, code, fields, st.headersOnly)
	}); err != nil {
		c.fail(err)
	}
}

// announcedTrailers returns the names in the Trailer header.
func announcedTrailers(header http.Header) (names []string) {
	for _, v := range header["Trailer"] {
		for name := range strings.SplitSeq(v, ",") {
			if name = http.CanonicalHeaderKey(strings.TrimSpace(name)); httpguts.ValidTrailerHeader(name) {
				names = append(names, name)
			}
		}
	}
	return names
}

// trailers returns what the handler, which has returned, set to follow the
// body, in both ways net/http knows.
func (st *http2ServerStream) trailers() http.Header {
	trailers := make(http.Header)
	for _, k := range announcedTrailers(st.header) {
		if v := st.header[k]; len(v) > 0 {
			trailers[k] = v
		}
	}
	for k, v := range st.header {
		if name, ok := strings.CutPrefix(k, http.TrailerPrefix); ok && len(v) > 0 && httpguts.ValidTrailerHeader(name) {
			trailers[http.CanonicalHeaderKey(name)] = v
		}
	}
	return trailers
}

func sortedFields(header http.Header) (fields []hysteria.HeaderField) {
	for _, name := range slices.Sorted(maps.Keys(header)) {
		for _, value := range header[name] {
			fields = append(fields, hysteria.HeaderField{Name: name, Value: value})
		}
	}
	return fields
}

// writeHeaderBlock writes a header block, or the trailers if code is 0.
func (c *http2ServerConn) writeHeaderBlock(fr *http2.Framer, id uint32, code int, fields []hysteria.HeaderField, endStream bool) error {
	c.mu.Lock()
	maxFrameSize := int(c.maxFrameSize)
	c.mu.Unlock()
	c.hbuf.Reset()
	if code != 0 {
		c.henc.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(code)})
	}
	for _, f := range fields {
		name := strings.ToLower(f.Name)
		switch name {
		case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
			continue
		}
		c.henc.WriteField(hpack.HeaderField{Name: name, Value: f.Value})
	}
	block := c.hbuf.Bytes()
	for first := true; first || len(block) > 0; first = false {
		chunk := block[:min(len(block), maxFrameSize)]
		block = block[len(chunk):]
		var err error
		if first {
			err = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: chunk, EndHeaders: len(block) == 0, EndStream: endStream})
		} else {
			err = fr.WriteContinuation(id, len(block) == 0, chunk)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (st *http2ServerStream) sendLoop() {
	defer close(st.sent)
	c := st.c
	buf := make([]byte, http2DefaultFrameSize)
	for {
		n, err := st.out.Read(buf)
		for data := buf[:n]; len(data) > 0; {
			allowed, err := st.awaitSendWindow(len(data))
			if err != nil {
				st.out.CloseWithError(err)
				st.cancel()
				return
			}
			if err := c.write(func(fr *http2.Framer) error {
				return fr.WriteData(st.id, false, data[:allowed])
			}); err != nil {
				c.fail(err)
				return
			}
			data = data[allowed:]
		}
		if err != nil {
			return
		}
	}
}

// awaitSendWindow takes up to n bytes of credit. Apart from a tunnel, a stream
// that gets none for stallTimeout is over, or a visitor who takes nothing but
// answers PINGs could hold it for ever.
func (st *http2ServerStream) awaitSendWindow(n int) (int, error) {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()
	var deadline time.Time
	for {
		switch {
		case st.resetErr != nil:
			return 0, st.resetErr
		case c.err != nil:
			return 0, c.err
		case st.sentEnd:
			return 0, errHTTP2StreamClosed
		}
		if window := min(c.connSendWindow, st.sendWindow); window > 0 {
			n = int(min(int64(n), window, int64(c.maxFrameSize)))
			c.connSendWindow -= int64(n)
			st.sendWindow -= int64(n)
			return n, nil
		}
		if !st.tunnel {
			if deadline.IsZero() {
				deadline = time.Now().Add(stallTimeout)
				defer c.wakeAfter(stallTimeout).Stop()
			} else if !time.Now().Before(deadline) {
				st.stalled = true
				c.cond.Broadcast() // a read of the upload ends as well
				return 0, errHTTP2Stalled
			}
		}
		c.cond.Wait()
	}
}

// wakeAfter wakes, after d, whoever waits for the state of the connection.
func (c *http2ServerConn) wakeAfter(d time.Duration) *time.Timer {
	return time.AfterFunc(d, func() {
		c.mu.Lock() // or it could come just before the Wait
		defer c.mu.Unlock()
		c.cond.Broadcast()
	})
}

type http2ResponseWriter struct {
	st     *http2ServerStream
	status int
}

func bodyAllowed(status int) bool {
	return status != http.StatusNoContent && status != http.StatusNotModified
}

func (w *http2ResponseWriter) Header() http.Header { return w.st.header }

func (w *http2ResponseWriter) WriteHeader(code int) {
	if code < 100 || code > 999 {
		panic(http.ErrAbortHandler) // no server in Go sends it
	}
	if w.status == 0 && code >= http.StatusOK {
		w.status = code
	}
	w.st.writeHeader(code)
}

func (w *http2ResponseWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if !bodyAllowed(w.status) {
		return 0, http.ErrBodyNotAllowed
	}
	if w.st.head {
		return len(p), nil
	}
	return w.st.out.Write(p)
}

// HangUp has the stream reset when the handler gives up as nginx does.
func (w *http2ResponseWriter) HangUp() { w.st.protocolError = w.st.c.site && !w.st.c.siteIsCaddy() }

func (w *http2ResponseWriter) Flush() { w.WriteHeader(http.StatusOK) }

func (w *http2ResponseWriter) SetWriteDeadline(t time.Time) error {
	return w.st.out.SetWriteDeadline(t)
}

type http2RequestBody struct {
	st *http2ServerStream
}

func (b *http2RequestBody) Read(p []byte) (int, error) {
	st := b.st
	c := st.c
	c.mu.Lock()
	var deadline time.Time // for a visitor of a masquerade, as nginx sets it
	for st.recv.Len() == 0 && !st.recvEnd && st.resetErr == nil && !st.stalled && c.err == nil {
		if c.site && !st.connect {
			if deadline.IsZero() {
				deadline = time.Now().Add(stallTimeout)
				defer c.wakeAfter(stallTimeout).Stop()
			} else if !time.Now().Before(deadline) {
				c.mu.Unlock()
				if err := c.resetStream(http2.StreamError{StreamID: st.id, Code: http2.ErrCodeProtocol}); err != nil {
					c.fail(err)
				}
				return 0, errHTTP2Stalled
			}
		}
		c.cond.Wait()
	}
	if st.recv.Len() == 0 {
		err := io.EOF
		switch {
		case st.resetErr != nil:
			err = st.resetErr
		case st.stalled && !st.recvEnd:
			err = errHTTP2Stalled
		case c.err != nil && !st.recvEnd:
			err = c.err
		}
		c.mu.Unlock()
		return 0, err
	}
	n, _ := st.recv.Read(p)
	st.recvUnacked += int64(n)
	c.connRecvUnacked += int64(n)
	streamUpdate, connUpdate := c.takeCredit(st)
	c.mu.Unlock()

	if err := c.returnCredit(st, streamUpdate, connUpdate); err != nil {
		c.fail(err)
	}
	return n, nil
}

func (b *http2RequestBody) Close() error {
	st := b.st
	c := st.c
	c.mu.Lock()
	done := st.recvEnd
	c.mu.Unlock()
	if !done {
		c.abortStream(st.id, errHTTP2RequestBodyClosed, true)
	}
	return nil
}
