package splithttp

import (
	"bytes"
	"context"
	"crypto/rand"
	gotls "crypto/tls"
	"encoding/base64"
	stderrors "errors"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	http_proto "github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type requestHandler struct {
	config         *Config
	host           string
	path           string
	ln             *Listener
	sessionMu      *sync.Mutex
	sessions       sync.Map
	localAddr      net.Addr
	socketSettings *internet.SocketConfig
}

type httpSession struct {
	uploadQueue *uploadQueue
	// for as long as the GET request is not opened by the client, this will be
	// open ("undone"), and the session may be expired within a certain TTL.
	// after the client connects, this becomes "done" and the session lives as
	// long as the GET request.
	isFullyConnected *done.Instance
	// ensures at most one GET binds to uploadQueue
	isGETBound atomic.Bool
}

func (h *requestHandler) upsertSession(sessionId string) *httpSession {
	// fast path
	currentSessionAny, ok := h.sessions.Load(sessionId)
	if ok {
		return currentSessionAny.(*httpSession)
	}

	// slow path
	h.sessionMu.Lock()
	defer h.sessionMu.Unlock()

	currentSessionAny, ok = h.sessions.Load(sessionId)
	if ok {
		return currentSessionAny.(*httpSession)
	}

	s := &httpSession{
		uploadQueue:      NewUploadQueue(h.ln.config.GetNormalizedScMaxBufferedPosts()),
		isFullyConnected: done.New(),
	}

	h.sessions.Store(sessionId, s)

	shouldReap := done.New()
	time.AfterFunc(30*time.Second, func() {
		shouldReap.Close()
	})
	go func() {
		select {
		case <-shouldReap.Wait():
			h.sessions.Delete(sessionId)
			s.uploadQueue.Close()
		case <-s.isFullyConnected.Wait():
		}
	}()

	return s
}

func (h *requestHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if len(h.host) > 0 && !internet.IsValidHTTPHost(request.Host, h.host) {
		errors.LogInfo(h.ln.ctx, "failed to validate host, request:", request.Host, ", config:", h.host)
		writer.WriteHeader(http.StatusNotFound)
		return
	}

	if !strings.HasPrefix(request.URL.Path, h.path) {
		errors.LogInfo(h.ln.ctx, "failed to validate path, request:", request.URL.Path, ", config:", h.path)
		writer.WriteHeader(http.StatusNotFound)
		return
	}

	h.config.WriteResponseHeader(writer, request.Method, request.Header)
	length := int(h.config.GetNormalizedXPaddingBytes().rand())
	config := XPaddingConfig{Length: length}

	if h.config.XPaddingObfsMode {
		config.Placement = XPaddingPlacement{
			Placement: h.config.XPaddingPlacement,
			Key:       h.config.XPaddingKey,
			Header:    h.config.XPaddingHeader,
		}
		config.Method = PaddingMethod(h.config.XPaddingMethod)
	} else {
		config.Placement = XPaddingPlacement{
			Placement: PlacementHeader,
			Header:    "X-Padding",
		}
	}

	h.config.ApplyXPaddingToResponse(writer, config)

	// A real CORS preflight always carries Access-Control-Request-Method. An OPTIONS request without it is an
	// uplink request (uplinkHTTPMethod: "OPTIONS") and must go through the normal handling below.
	if request.Method == "OPTIONS" && request.Header.Get("Access-Control-Request-Method") != "" {
		writer.WriteHeader(http.StatusOK)
		return
	}

	/*
		clientVer := []int{0, 0, 0}
		x_version := strings.Split(request.URL.Query().Get("x_version"), ".")
		for j := 0; j < 3 && len(x_version) > j; j++ {
			clientVer[j], _ = strconv.Atoi(x_version[j])
		}
	*/

	validRange := h.config.GetNormalizedXPaddingBytes()
	paddingValue, paddingPlacement := h.config.ExtractXPaddingFromRequest(request, h.config.XPaddingObfsMode)

	if !h.config.IsPaddingValid(paddingValue, validRange.From, validRange.To, PaddingMethod(h.config.XPaddingMethod)) {
		errors.LogInfo(h.ln.ctx, "invalid padding ("+paddingPlacement+") length:", int32(len(paddingValue)))
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	obfsPaddingAccepted := h.config.XPaddingObfsMode && paddingValue != ""

	sessionId, seqStr := h.config.ExtractMetaFromRequest(request, h.path)

	if sessionId == "" && h.config.Mode != "" && h.config.Mode != "auto" && h.config.Mode != "stream-one" && h.config.Mode != "stream-up" {
		errors.LogInfo(h.ln.ctx, "stream-one mode is not allowed")
		writer.WriteHeader(http.StatusBadRequest)
		return
	}

	var remoteAddr net.Addr
	var err error
	remoteAddr, err = net.ResolveTCPAddr("tcp", request.RemoteAddr)
	if err != nil {
		remoteAddr = &net.TCPAddr{
			IP:   []byte{0, 0, 0, 0},
			Port: 0,
		}
	}
	if request.ProtoMajor == 3 {
		remoteAddr = &net.UDPAddr{
			IP:   remoteAddr.(*net.TCPAddr).IP,
			Port: remoteAddr.(*net.TCPAddr).Port,
		}
	}
	physicalPeer, hasPhysicalPeer := internet.PhysicalPeerFromContext(request.Context())
	if !hasPhysicalPeer && request.ProtoMajor == 3 {
		physicalPeer, hasPhysicalPeer = net.CopyPhysicalPeer(remoteAddr)
	}
	acceptedProxyPeer, hasAcceptedProxyPeer := internet.AcceptedProxyPeerFromContext(request.Context())
	var trustedXFF []string
	if h.socketSettings != nil {
		trustedXFF = h.socketSettings.TrustedXForwardedFor
	}
	remoteAddr = http_proto.ApplyTrustedXForwardedFor(request.Header, trustedXFF, remoteAddr)

	var currentSession *httpSession
	if sessionId != "" {
		currentSession = h.upsertSession(sessionId)
	}
	scMaxEachPostBytes := int(h.ln.config.GetNormalizedScMaxEachPostBytes().To)
	isUplinkRequest := false

	switch request.Method {
	case "GET":
		isUplinkRequest = seqStr != ""
	default:
		isUplinkRequest = true
	}

	uplinkDataKey := h.config.UplinkDataKey

	if isUplinkRequest && sessionId != "" { // stream-up, packet-up
		if seqStr == "" {
			if h.config.Mode != "" && h.config.Mode != "auto" && h.config.Mode != "stream-up" {
				errors.LogInfo(h.ln.ctx, "stream-up mode is not allowed")
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			httpSC := &httpServerConn{
				Instance:       done.New(),
				body:           request.Body,
				ResponseWriter: writer,
			}
			err = currentSession.uploadQueue.Push(Packet{
				Reader: httpSC,
			})
			if err != nil {
				errors.LogInfoInner(h.ln.ctx, err, "failed to upload (PushReader)")
				writer.WriteHeader(http.StatusConflict)
			} else {
				writer.Header().Set("X-Accel-Buffering", "no")
				writer.Header().Set("Cache-Control", "no-store")
				writer.WriteHeader(http.StatusOK)
				scStreamUpServerSecs := h.config.GetNormalizedScStreamUpServerSecs()
				hasLegacyRefererCompatMarker := request.Header.Get("Referer") != ""
				if (hasLegacyRefererCompatMarker || obfsPaddingAccepted) && scStreamUpServerSecs.To > 0 {
					padding := startStreamUpPadding(func() error {
						_, err := httpSC.Write(bytes.Repeat([]byte{'X'}, int(h.config.GetNormalizedXPaddingBytes().rand())))
						return err
					}, func() time.Duration {
						return time.Duration(scStreamUpServerSecs.rand()) * time.Second
					})
					defer padding.Stop()
				}
				select {
				case <-request.Context().Done():
				case <-httpSC.Wait():
				}
			}
			httpSC.Close()
			return
		}

		if h.config.Mode != "" && h.config.Mode != "auto" && h.config.Mode != "packet-up" {
			errors.LogInfo(h.ln.ctx, "packet-up mode is not allowed")
			writer.WriteHeader(http.StatusBadRequest)
			return
		}

		dataPlacement := h.config.GetNormalizedUplinkDataPlacement()
		var headerPayload []byte
		if dataPlacement == PlacementAuto || dataPlacement == PlacementHeader {
			var headerPayloadChunks []string
			for i := 0; true; i++ {
				chunk := request.Header.Get(fmt.Sprintf("%s-%d", uplinkDataKey, i))
				if chunk == "" {
					break
				}
				headerPayloadChunks = append(headerPayloadChunks, chunk)
			}
			headerPayloadEncoded := strings.Join(headerPayloadChunks, "")
			headerPayload, err = base64.RawURLEncoding.DecodeString(headerPayloadEncoded)
			if err != nil {
				errors.LogInfo(h.ln.ctx, "Invalid base64 in header's payload: ", err.Error())
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
		}

		var cookiePayload []byte
		if dataPlacement == PlacementAuto || dataPlacement == PlacementCookie {
			var cookiePayloadChunks []string
			for i := 0; true; i++ {
				cookieName := fmt.Sprintf("%s_%d", uplinkDataKey, i)
				if c, _ := request.Cookie(cookieName); c != nil {
					cookiePayloadChunks = append(cookiePayloadChunks, c.Value)
				} else {
					break
				}
			}
			cookiePayloadEncoded := strings.Join(cookiePayloadChunks, "")
			cookiePayload, err = base64.RawURLEncoding.DecodeString(cookiePayloadEncoded)
			if err != nil {
				errors.LogInfo(h.ln.ctx, "Invalid base64 in cookies' payload: ", err.Error())
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
		}

		var bodyPayload []byte
		if dataPlacement == PlacementAuto || dataPlacement == PlacementBody {
			var readErr error
			if request.ContentLength > int64(scMaxEachPostBytes) {
				errors.LogInfo(h.ln.ctx, "Too large upload. scMaxEachPostBytes is set to ", scMaxEachPostBytes, "but request size exceed it. Adjust scMaxEachPostBytes on the server to be at least as large as client.")
				writer.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			if request.ContentLength > 0 {
				bodyPayload = make([]byte, request.ContentLength)
				_, readErr = io.ReadFull(request.Body, bodyPayload)
			} else {
				bodyPayload, readErr = buf.ReadAllToBytes(io.LimitReader(request.Body, int64(scMaxEachPostBytes)+1))
			}
			if readErr != nil {
				errors.LogInfoInner(h.ln.ctx, readErr, "failed to read body payload")
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
		}

		var payload []byte
		switch dataPlacement {
		case PlacementHeader:
			payload = headerPayload
		case PlacementCookie:
			payload = cookiePayload
		case PlacementBody:
			payload = bodyPayload
		case PlacementAuto:
			payload = slices.Concat(headerPayload, cookiePayload, bodyPayload)
		}

		if len(payload) > scMaxEachPostBytes {
			errors.LogInfo(h.ln.ctx, "Too large upload. scMaxEachPostBytes is set to ", scMaxEachPostBytes, "but request size exceed it. Adjust scMaxEachPostBytes on the server to be at least as large as client.")
			writer.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}

		seq, err := strconv.ParseUint(seqStr, 10, 64)
		if err != nil {
			errors.LogInfoInner(h.ln.ctx, err, "failed to upload (ParseUint)")
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}

		err = currentSession.uploadQueue.Push(Packet{
			Payload: payload,
			Seq:     seq,
		})
		if err != nil {
			errors.LogInfoInner(h.ln.ctx, err, "failed to upload (PushPayload)")
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}

		if len(bodyPayload) == 0 {
			// Methods without a body are usually cached by default.
			writer.Header().Set("Cache-Control", "no-store")
		}

		writer.WriteHeader(http.StatusOK)
	} else if request.Method == "GET" || sessionId == "" { // stream-down, stream-one
		if sessionId != "" {
			if !currentSession.isGETBound.CompareAndSwap(false, true) {
				errors.LogInfo(context.Background(), "duplicate GET request on session")
				writer.WriteHeader(http.StatusForbidden)
				return
			}
			// after GET is done, the connection is finished. disable automatic
			// session reaping, and handle it in defer
			currentSession.isFullyConnected.Close()
			defer h.sessions.Delete(sessionId)
		}

		// magic header instructs nginx + apache to not buffer response body
		writer.Header().Set("X-Accel-Buffering", "no")
		// A web-compliant header telling all middleboxes to disable caching.
		// Should be able to prevent overloading the cache, or stop CDNs from
		// teeing the response stream into their cache, causing slowdowns.
		writer.Header().Set("Cache-Control", "no-store")

		if !h.config.NoSSEHeader {
			// magic header to make the HTTP middle box consider this as SSE to disable buffer
			writer.Header().Set("Content-Type", "text/event-stream")
		}

		writer.WriteHeader(http.StatusOK)
		writer.(http.Flusher).Flush()

		httpSC := &httpServerConn{
			Instance:       done.New(),
			body:           request.Body,
			ResponseWriter: writer,
			wakes:          sessionId == "", // stream-one reads this request
			ended:          request.Body == http.NoBody,
		}
		localAddr := h.localAddr
		if la, ok := request.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && la != nil {
			localAddr = la
		}
		conn := splitConn{
			writer:     httpSC,
			reader:     httpSC,
			remoteAddr: remoteAddr,
			localAddr:  localAddr,
		}
		if sessionId != "" { // if not stream-one
			conn.reader = currentSession.uploadQueue
			conn.muxKeepAlive = h.ln.config.GetMuxKeepAliveSecs()
			conn.muxKeepAliveB = h.ln.config.GetMuxKeepAliveBytes()
			conn.markWritten()
		}

		virtualConn := net.Conn(&conn)
		if hasPhysicalPeer || hasAcceptedProxyPeer {
			virtualConn = net.WithPeerProvenance(physicalPeer, acceptedProxyPeer, virtualConn)
		}
		parent := h.ln.ctx
		if dest, ok := internet.OriginalDestinationFromContext(request.Context()); ok {
			parent = internet.ContextWithOriginalDestination(parent, dest)
		}
		connCtx, cancel := xctx.ContextWithParents(parent, request.Context())
		defer cancel()
		// The worker serves the connection inline, so addConn returns only once
		// the session is over and the select below cannot see the GET end.
		// Close the connection when the request ends, whatever handler serves
		// it: a reader of the upload queue would otherwise wait for packets
		// nobody sends, and a Mux.Cool worker holding an XUDP flow is never
		// idle enough to end it.
		stopCloseOnDone := context.AfterFunc(request.Context(), func() { conn.Close() })
		defer stopCloseOnDone()
		// "A ResponseWriter may not be used after [Handler.ServeHTTP] has returned."
		defer conn.Close()
		if httpSC.wakes && request.ProtoMajor == 1 {
			defer httpSC.endHTTP1(request.ProtoAtLeast(1, 1))
		}
		h.ln.addConn(connCtx, stat.Connection(virtualConn))

		select {
		case <-connCtx.Done():
		case <-httpSC.Wait():
		}
	} else {
		errors.LogInfo(h.ln.ctx, "unsupported method: ", request.Method)
		writer.WriteHeader(http.StatusMethodNotAllowed)
	}
}

type httpServerConn struct {
	sync.Mutex
	*done.Instance
	body io.Reader // no need to Close request.Body
	http.ResponseWriter

	// wakes lets Close end a read that waits for the client; woke tells that
	// it did so.
	wakes, woke bool
	reading     atomic.Bool
	readAccess  sync.Mutex // held while the body is read
	ended       bool       // the body was read to its end; guarded by readAccess
}

func (c *httpServerConn) Read(b []byte) (int, error) {
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	if c.ended {
		return 0, io.EOF
	}
	c.reading.Store(true) // before Done, so that this read or Close sees the other
	defer c.reading.Store(false)
	if c.Done() {
		return 0, io.ErrClosedPipe
	}
	n, err := c.body.Read(b)
	c.ended = err == io.EOF
	return n, err
}

func (c *httpServerConn) Write(b []byte) (int, error) {
	c.Lock()
	defer c.Unlock()
	if c.Done() {
		return 0, io.ErrClosedPipe
	}
	n, err := c.ResponseWriter.Write(b)
	if err == nil {
		c.ResponseWriter.(http.Flusher).Flush()
	}
	return n, err
}

// Close also ends a read that waits for the client if wakes is set. Without
// that only the return of ServeHTTP would, which waits for the reader's
// handler in turn. It touches the deadline for such a read only: over HTTP/1.1
// the deadline is the connection's (endHTTP1).
func (c *httpServerConn) Close() error {
	c.Lock()
	defer c.Unlock()
	if c.Done() {
		return nil
	}
	err := c.Instance.Close()
	if c.wakes && c.reading.Load() {
		c.woke = true
		_ = http.NewResponseController(c.ResponseWriter).SetReadDeadline(time.Unix(1, 0))
	}
	return err
}

// endHTTP1 ends the HTTP/1.1 connection of a request whose reader Close woke.
// The deadline failed a read of the connection itself, for which net/http
// cancels the context of every later request on it, and still reuses it. So
// the response is ended here, and the connection closed as net/http closes one
// with an unread body: the write side first, the rest a moment later, so that
// the client gets the end of the response before a reset.
func (c *httpServerConn) endHTTP1(chunked bool) {
	c.Lock()
	woke := c.woke
	c.Unlock()
	if !woke {
		return
	}
	c.readAccess.Lock() // The deadline has ended the read.
	defer c.readAccess.Unlock()
	conn, buffered, err := http.NewResponseController(c.ResponseWriter).Hijack()
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	if chunked {
		_, _ = buffered.WriteString("0\r\n\r\n")
	}
	_ = buffered.Flush()
	if closer, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
	}
	time.AfterFunc(500*time.Millisecond, func() { _ = conn.Close() })
}

type Listener struct {
	sync.Mutex
	ctx          context.Context
	server       http.Server
	h3server     *http3.Server
	listener     net.Listener
	h3listener   http3.QUICListener
	h3transport  *quic.Transport
	h3PacketConn net.PacketConn
	h3ServeDone  chan struct{}
	closeOnce    sync.Once
	closeErr     error
	config       *Config
	addConn      internet.ConnHandler
	isH3         bool
}

var listenQUICEarly = func(transport *quic.Transport, tlsConfig *gotls.Config, config *quic.Config) (http3.QUICListener, error) {
	return transport.ListenEarly(tlsConfig, config)
}

func ListenXH(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, addConn internet.ConnHandler) (internet.Listener, error) {
	l := &Listener{
		ctx:     ctx,
		addConn: addConn,
	}
	l.config = streamSettings.ProtocolSettings.(*Config)
	if l.config != nil {
		if streamSettings.SocketSettings == nil {
			streamSettings.SocketSettings = &internet.SocketConfig{}
		}
	}
	handler := &requestHandler{
		config:         l.config,
		host:           l.config.Host,
		path:           l.config.GetNormalizedPath(),
		ln:             l,
		sessionMu:      &sync.Mutex{},
		sessions:       sync.Map{},
		socketSettings: streamSettings.SocketSettings,
	}
	tlsConfig := getTLSConfig(streamSettings)
	l.isH3 = len(tlsConfig.NextProtos) == 1 && tlsConfig.NextProtos[0] == "h3"

	var err error
	var http2Config *http.HTTP2Config
	if l.isH3 {
		pktConn, err := streamSettings.FinalMask.ListenUDP(ctx, &net.UDPAddr{IP: address.IP(), Port: int(port)})
		if err != nil {
			return nil, errors.New("failed to listen UDP for XHTTP/3 on ", address, ":", port).Base(err)
		}

		quicParams := streamSettings.QuicParams
		if quicParams == nil {
			quicParams = &internet.QuicParams{
				BbrProfile: string(bbr.ProfileStandard),
			}
		}

		quicConfig := &quic.Config{
			InitialStreamReceiveWindow:     quicParams.InitStreamReceiveWindow,
			MaxStreamReceiveWindow:         quicParams.MaxStreamReceiveWindow,
			InitialConnectionReceiveWindow: quicParams.InitConnReceiveWindow,
			MaxConnectionReceiveWindow:     quicParams.MaxConnReceiveWindow,
			MaxIdleTimeout:                 time.Duration(quicParams.MaxIdleTimeout) * time.Second,
			MaxIncomingStreams:             quicParams.MaxIncomingStreams,
			DisablePathMTUDiscovery:        quicParams.DisablePathMtuDiscovery || (runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"),
		}

		var statelessResetKey *quic.StatelessResetKey
		if !quicParams.DisableStatelessReset {
			statelessResetKey = &quic.StatelessResetKey{}
			if _, err := rand.Read(statelessResetKey[:]); err != nil {
				_ = pktConn.Close()
				return nil, errors.New("failed to generate XHTTP stateless reset key").Base(err)
			}
		}

		l.h3transport = internet.NewQUICTransport(pktConn, quicParams)
		l.h3transport.StatelessResetKey = statelessResetKey
		l.h3PacketConn = pktConn
		l.h3listener, err = listenQUICEarly(l.h3transport, tlsConfig, quicConfig)
		if err != nil {
			_ = l.h3transport.Close()
			_ = l.h3PacketConn.Close()
			return nil, errors.New("failed to listen QUIC for XHTTP/3 on ", address, ":", port).Base(err)
		}
		l.h3listener = &QListener{
			QUICListener: l.h3listener,
			quicParams:   quicParams,
		}
		errors.LogInfo(ctx, "listening QUIC for XHTTP/3 on ", address, ":", port)

		handler.localAddr = l.h3listener.Addr()

		l.h3server = &http3.Server{
			Handler: handler,
		}
		l.h3ServeDone = make(chan struct{})
		go func() {
			defer close(l.h3ServeDone)
			if err := l.h3server.ServeListener(l.h3listener); err != nil {
				errors.LogErrorInner(ctx, err, "failed to serve HTTP/3 for XHTTP/3")
			}
		}()
	} else {
		// Parsed before binding, so a bad config leaves no listener behind.
		if http2Config, err = l.config.serverHTTP2Config(); err != nil {
			return nil, err
		}
		var addr net.Addr
		if port == net.Port(0) { // unix
			addr = &net.UnixAddr{Name: address.Domain(), Net: "unix"}
		} else { // tcp
			addr = &net.TCPAddr{IP: address.IP(), Port: int(port)}
		}
		l.listener, err = streamSettings.FinalMask.ListenTCP(ctx, addr)
		if err != nil {
			return nil, errors.New("failed to listen ", addr.Network(), " for XHTTP on ", address, ":", port).Base(err)
		}
		errors.LogInfo(ctx, "listening ", addr.Network(), " for XHTTP on ", address, ":", port)
	}

	// tcp/unix (h1/h2)
	if l.listener != nil {
		if config := tls.ConfigFromStreamSettings(streamSettings); config != nil {
			if tlsConfig := config.GetTLSConfig(); tlsConfig != nil {
				l.listener = gotls.NewListener(l.listener, tlsConfig)
			}
		}
		if config := reality.ConfigFromStreamSettings(streamSettings); config != nil {
			// The HTTP/2 server sends what the target sends after the
			// handshake, shaped as the target's records, see shapeConn.
			realityConfig := config.GetREALITYConfig()
			realityConfig.AppRecords = realityConfig.BrowserMode
			l.listener = goreality.NewListener(l.listener, realityConfig)
			if realityConfig.AppRecords {
				shaped := &shapeListener{Listener: l.listener}
				l.listener = shaped
				if !l.config.h2FlowOn() {
					// net/http accumulates small increments instead of
					// sending a standalone bootstrap frame.
					if grant := h2ConnWindow(http2Config) - h2InitWindow; grant >= 4<<10 {
						shaped.startupGrant = uint32(grant)
					}
				}
			}
		}
		l.listener = internet.NewOnceCloseListener(l.listener)

		handler.localAddr = l.listener.Addr()

		// server can handle both plaintext HTTP/1.1 and h2c
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		l.server = http.Server{
			Handler:           handler,
			ReadHeaderTimeout: time.Second * 4,
			MaxHeaderBytes:    l.config.GetNormalizedServerMaxHeaderBytes(),
			Protocols:         protocols,
			ConnContext:       internet.ContextWithPhysicalPeer,
			HTTP2:             http2Config,
		}
		if l.config.h2FlowOn() {
			fl := &flowListener{Listener: l.listener, up: flowDefault, down: flowDefault, sendWindow: l.config.h2SendWindow(), noQueueCuts: l.config.GetH2Flow().GetNoQueueCuts()}
			fl.connWindow = h2ConnWindow(l.server.HTTP2)
			l.listener = fl
		}
		if sockopt := streamSettings.SocketSettings; port != 0 && sockopt != nil && sockopt.ReceiveOriginalDestAddress {
			// Compose with the physical peer context: replacing it would drop
			// the provenance of every connection (docs/FORK.md).
			l.server.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
				ctx = internet.ContextWithPhysicalPeer(ctx, conn)
				return internet.CaptureOriginalDestination(ctx, conn, sockopt)
			}
		}
		go func() {
			if err := l.server.Serve(l.listener); err != nil {
				errors.LogErrorInner(ctx, err, "failed to serve HTTP for XHTTP")
			}
		}()
	}

	return l, err
}

// Addr implements net.Listener.Addr().
func (ln *Listener) Addr() net.Addr {
	if ln.h3listener != nil {
		return ln.h3listener.Addr()
	}
	if ln.listener != nil {
		return ln.listener.Addr()
	}
	return nil
}

// Close implements net.Listener.Close().
func (ln *Listener) Close() error {
	ln.closeOnce.Do(func() {
		if ln.h3server != nil {
			closeSocket := internet.LimitQUICClose(ln.h3PacketConn)
			ln.closeErr = errors.Combine(ln.h3server.Close(), ln.h3transport.Close(), closeSocket())
			<-ln.h3ServeDone
			return
		}
		if ln.listener != nil {
			// Close the server as well: it keeps serving the connections it
			// accepted, and a client opens its next sessions on them.
			ln.closeErr = ln.server.Close()
			// Serve may not have taken the listener yet.
			if err := ln.listener.Close(); err != nil && ln.closeErr == nil && !stderrors.Is(err, stdnet.ErrClosed) {
				ln.closeErr = err
			}
			return
		}
		ln.closeErr = errors.New("listener does not have an HTTP/3 server or a net.listener")
	})
	return ln.closeErr
}

func getTLSConfig(streamSettings *internet.MemoryStreamConfig) *gotls.Config {
	config := tls.ConfigFromStreamSettings(streamSettings)
	if config == nil {
		return &gotls.Config{}
	}
	return config.GetTLSConfig()
}

type QListener struct {
	http3.QUICListener
	quicParams *internet.QuicParams
}

func (l *QListener) Accept(ctx context.Context) (*quic.Conn, error) {
	conn, err := l.QUICListener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	switch l.quicParams.Congestion {
	case "reno":
	case "", "bbr":
		congestion.UseBBR(conn, bbr.Profile(l.quicParams.BbrProfile))
	case "force-brutal":
		congestion.UseBrutal(conn, l.quicParams.BrutalUp, l.quicParams.BrutalDisableLossCompensation)
	default:
		panic(l.quicParams.Congestion)
	}
	return conn, nil
}
