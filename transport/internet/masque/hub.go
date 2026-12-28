package masque

import (
	"context"
	"crypto/rand"
	gotls "crypto/tls"
	go_errors "errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/masque/connectip"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

type Listener struct {
	path       pathMatcher
	masquerade http.Handler // answers everyone but the users; nil without a masquerade
	addConn    internet.ConnHandler
	ctx        context.Context
	cancel     context.CancelFunc

	quicServer   *http3.Server
	quicListener *quic.Listener
	transport    *quic.Transport
	pktConn      net.PacketConn
	tcpListener  net.Listener

	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func serverVersions(config *tls.Config) (h2, h3 bool) {
	h2 = slices.Contains(config.NextProtocol, http2.NextProtoTLS)
	h3 = slices.Contains(config.NextProtocol, http3.NextProtoH3) || !h2
	return h2, h3
}

func Listen(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	if address.Family().IsDomain() {
		return nil, errors.New("address is domain")
	}
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tlsConfig == nil {
		return nil, errors.New("tls config is nil")
	}
	config := streamSettings.ProtocolSettings.(*Config)
	path, err := newPathMatcher(config.Path)
	if err != nil {
		return nil, err
	}

	masquerade, err := newMasquerade(ctx, config.Masquerade)
	if err != nil {
		return nil, err
	}

	l := &Listener{
		path:       path,
		masquerade: masquerade,
		addConn:    handler,
		conns:      make(map[net.Conn]struct{}),
	}
	l.ctx, l.cancel = context.WithCancel(ctx)
	h2, h3 := serverVersions(tlsConfig)
	if h3 {
		if err := l.listenHTTP3(address, port, streamSettings, tlsConfig); err != nil {
			l.Close()
			return nil, err
		}
		errors.LogInfo(ctx, "listening UDP for MASQUE over HTTP/3 on ", address, ":", port)
	}
	if h2 {
		if err := l.listenHTTP2(ctx, address, port, streamSettings, tlsConfig); err != nil {
			l.Close()
			return nil, err
		}
		errors.LogInfo(ctx, "listening TCP for MASQUE over HTTP/2 on ", address, ":", port)
	}
	return l, nil
}

func (l *Listener) listenHTTP3(address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, tlsConfig *tls.Config) error {
	quicParams := streamSettings.QuicParams
	if quicParams == nil {
		quicParams = &internet.QuicParams{
			BbrProfile: string(bbr.ProfileStandard),
		}
	}
	switch quicParams.Congestion {
	case "", "reno", "bbr", "brutal", "force-brutal":
	default:
		return errors.New("unknown congestion control: ", quicParams.Congestion)
	}
	quicConfig := &quic.Config{
		InitialStreamReceiveWindow:     quicParams.InitStreamReceiveWindow,
		MaxStreamReceiveWindow:         quicParams.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: quicParams.InitConnReceiveWindow,
		MaxConnectionReceiveWindow:     quicParams.MaxConnReceiveWindow,
		MaxIdleTimeout:                 time.Duration(quicParams.MaxIdleTimeout) * time.Second,
		KeepAlivePeriod:                time.Duration(quicParams.KeepAlivePeriod) * time.Second,
		MaxIncomingStreams:             quicParams.MaxIncomingStreams,
		InitialPacketSize:              initialPacketSize,
		DisablePathMTUDiscovery:        quicParams.DisablePathMtuDiscovery || (runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"),
		EnableDatagrams:                true,
		DisablePathManager:             true,
	}
	if quicParams.MaxIdleTimeout == 0 {
		quicConfig.MaxIdleTimeout = 30 * time.Second
	}

	udpAddr := &net.UDPAddr{IP: address.IP(), Port: int(port)}
	var err error
	l.pktConn, err = streamSettings.FinalMask.ListenUDP(l.ctx, udpAddr)
	if err != nil {
		return errors.New("failed to listen UDP on ", address, ":", port).Base(err)
	}
	return l.serveHTTP3(tlsConfig.GetTLSConfig(), quicConfig, quicParams)
}

// useCongestion gives a connection the configured congestion control. Tests replace it.
var useCongestion = func(conn *quic.Conn, quicParams *internet.QuicParams) {
	switch quicParams.Congestion {
	case "reno":
	case "", "bbr", "brutal":
		congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
	case "force-brutal":
		congestion.UseBrutal(conn, quicParams.BrutalUp, quicParams.BrutalDisableLossCompensation)
	}
}

// serveHTTP3 serves what comes to pktConn.
func (l *Listener) serveHTTP3(gotlsConfig *gotls.Config, quicConfig *quic.Config, quicParams *internet.QuicParams) error {
	var resetKey *quic.StatelessResetKey
	if !quicParams.DisableStatelessReset {
		resetKey = &quic.StatelessResetKey{}
		common.Must2(rand.Read(resetKey[:]))
	}
	l.transport = &quic.Transport{Conn: l.pktConn, DisableGSO: quicParams.DisableGSO, StatelessResetKey: resetKey, ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
		return context.WithValue(ctx, http3VisitorKey{}, &http3Visitor{}), nil // its streams inherit it
	}}

	gotlsConfig.NextProtos = []string{http3.NextProtoH3}
	var err error
	l.quicListener, err = l.transport.Listen(gotlsConfig, quicConfig)
	if err != nil {
		return err
	}
	l.quicServer = &http3.Server{
		Handler:          l,
		EnableDatagrams:  true,
		StreamDispatcher: l.dispatchHTTP3,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			// Only a tunnel takes it, as in Hysteria: a site that sends its pages
			// with BBR or Brutal is told from one that does not.
			ctx = context.WithValue(ctx, tunnelCongestionKey{}, sync.OnceFunc(func() {
				useCongestion(conn, quicParams)
			}))
			ctx = context.WithValue(ctx, connAddrsKey{}, connAddrs{local: conn.LocalAddr(), remote: conn.RemoteAddr()})
			if l.masquerade != nil {
				idle := newVisitorIdle(func(bool) time.Duration { return l.idleTimeout() }, func() { conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), l.idleReason()) })
				context.AfterFunc(conn.Context(), idle.stop)
				ctx = context.WithValue(ctx, visitorIdleKey{}, idle)
				if visitor, ok := ctx.Value(http3VisitorKey{}).(*http3Visitor); ok {
					visitor.conn, visitor.idle = conn, idle
				}
			}
			return ctx
		},
	}
	go func() {
		if err := l.quicServer.ServeListener(l.quicListener); err != nil && !go_errors.Is(err, quic.ErrServerClosed) && !go_errors.Is(err, http.ErrServerClosed) {
			errors.LogErrorInner(l.ctx, err, "failed to serve MASQUE over HTTP/3")
		}
	}()
	return nil
}

func (l *Listener) listenHTTP2(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, tlsConfig *tls.Config) error {
	tcpAddr := &net.TCPAddr{IP: address.IP(), Port: int(port)}
	var err error
	l.tcpListener, err = streamSettings.FinalMask.ListenTCP(ctx, tcpAddr)
	if err != nil {
		return errors.New("failed to listen TCP on ", address, ":", port).Base(err)
	}
	gotlsConfig := tlsConfig.GetTLSConfig()
	gotlsConfig.NextProtos = []string{http2.NextProtoTLS}
	if l.masquerade != nil {
		gotlsConfig.NextProtos = append(gotlsConfig.NextProtos, "http/1.1") // as any web site
	}
	go l.acceptHTTP2(gotlsConfig)
	return nil
}

func (l *Listener) acceptHTTP2(config *gotls.Config) {
	for {
		conn, err := l.tcpListener.Accept()
		if err != nil {
			if l.ctx.Err() != nil || strings.Contains(err.Error(), "closed") {
				return
			}
			errors.LogWarningInner(l.ctx, err, "failed to accept MASQUE connections")
			if strings.Contains(err.Error(), "too many") {
				time.Sleep(500 * time.Millisecond)
			}
			continue
		}
		go l.serveHTTP2Conn(conn, config)
	}
}

func (l *Listener) serveHTTP2Conn(conn net.Conn, config *gotls.Config) {
	if l.masquerade != nil {
		conn = newVisitorConn(conn)
	}
	tlsConn := tls.Server(conn, config).(*tls.Conn)
	if !l.track(tlsConn, true) {
		tlsConn.Close()
		return
	}
	defer l.track(tlsConn, false)
	timeout := http2HandshakeTimeout
	if l.masquerade != nil {
		timeout = firstRequestTimeout
	}
	ctx, cancel := context.WithTimeout(l.ctx, timeout)
	err := tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		errors.LogDebugInner(ctx, err, "MASQUE: TLS handshake failed")
		tlsConn.Close()
		return
	}
	if protocol := tlsConn.NegotiatedProtocol(); protocol != http2.NextProtoTLS {
		if l.masquerade != nil {
			if site, ok := l.masquerade.(*webSite); ok && site.handHTTP1(l.ctx, tlsConn) {
				return
			}
			serveHTTP1(l.ctx, tlsConn, l.masquerade, l.idleTimeout)
			return
		}
		errors.LogDebug(ctx, "MASQUE: the client negotiated ", protocol, " instead of h2")
		tlsConn.Close()
		return
	}
	var idleTimeout func() time.Duration
	if l.masquerade != nil {
		idleTimeout = l.idleTimeout
	}
	serveHTTP2(l.ctx, tlsConn, l, idleTimeout)
}

func (l *Listener) track(conn net.Conn, add bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !add {
		delete(l.conns, conn)
		return true
	}
	if l.ctx.Err() != nil {
		return false
	}
	l.conns[conn] = struct{}{}
	return true
}

func (l *Listener) Addr() net.Addr {
	if l.tcpListener != nil {
		return l.tcpListener.Addr()
	}
	return l.quicListener.Addr()
}

func (l *Listener) Close() error {
	l.cancel()
	var errs []error
	if l.quicServer != nil {
		errs = append(errs, l.quicServer.Close())
	}
	if l.quicListener != nil {
		errs = append(errs, l.quicListener.Close())
	}
	if l.transport != nil {
		errs = append(errs, l.transport.Close())
	}
	if l.pktConn != nil {
		errs = append(errs, l.pktConn.Close())
	}
	if l.tcpListener != nil {
		errs = append(errs, l.tcpListener.Close())
	}
	l.mu.Lock()
	for conn := range l.conns {
		conn.Close()
	}
	l.mu.Unlock()
	return errors.Combine(errs...)
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if idle, ok := r.Context().Value(visitorIdleKey{}).(*visitorIdle); ok {
		defer idle.end()
		if !idle.begin() {
			panic(http.ErrAbortHandler)
		}
	}
	match := l.path.match(r.URL)
	if !match && l.masquerade == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	request, err := connectip.ParseProxyRequest(r)
	if l.masquerade != nil && (!match || err != nil) {
		l.masquerade.ServeHTTP(w, r)
		return
	}
	if err != nil {
		status := http.StatusBadRequest
		if perr, ok := go_errors.AsType[*connectip.ProxyRequestParseError](err); ok {
			status = perr.HTTPStatus
		}
		w.WriteHeader(status)
		return
	}
	addrs, _ := r.Context().Value(connAddrsKey{}).(connAddrs)
	conn := &ServerConn{
		w:            w,
		request:      r,
		proxyRequest: request,
		masquerade:   l.masquerade,
		local:        addrs.local,
		remote:       addrs.remote,
		done:         make(chan struct{}),
	}
	connCtx, cancel := xctx.ContextWithParents(l.ctx, r.Context())
	defer cancel()
	l.addConn(connCtx, conn)
	select {
	case <-conn.done:
	case <-connCtx.Done():
		conn.Close()
	}
	if conn.aborted {
		panic(http.ErrAbortHandler)
	}
}

type pathMatcher struct {
	path  string
	query url.Values
}

func newPathMatcher(path string) (pathMatcher, error) {
	u, err := url.ParseRequestURI(path)
	if err != nil || !strings.HasPrefix(u.Path, "/") {
		return pathMatcher{}, errors.New("invalid path: ", path)
	}
	return pathMatcher{path: u.Path, query: u.Query()}, nil
}

func (m pathMatcher) match(u *url.URL) bool {
	return u.Path == m.path && maps.EqualFunc(u.Query(), m.query, slices.Equal[[]string])
}

type ServerConn struct {
	w            http.ResponseWriter
	request      *http.Request
	proxyRequest *connectip.ProxyRequest
	masquerade   http.Handler
	local        net.Addr
	remote       net.Addr
	answer       sync.Once
	aborted      bool // the masquerade gave up its answer; set within answer
	mu           sync.Mutex
	ipConn       *connectip.Conn
	done         chan struct{}
	closeOnce    sync.Once
}

func (c *ServerConn) Request() *http.Request {
	return c.request
}

func (c *ServerConn) Accept() (*connectip.Conn, error) {
	var err error = errors.New("the request was already answered")
	c.answer.Do(func() {
		var ipConn *connectip.Conn
		ipConn, err = (&connectip.Proxy{}).Proxy(c.w, c.proxyRequest)
		c.mu.Lock()
		c.ipConn = ipConn
		c.mu.Unlock()
		if err != nil {
			return
		}
		// a user from now on
		if idle, ok := c.request.Context().Value(visitorIdleKey{}).(*visitorIdle); ok {
			idle.stop()
		}
		if use, ok := c.request.Context().Value(tunnelCongestionKey{}).(func()); ok {
			use()
		}
	})
	if err != nil {
		return nil, err
	}
	return c.ipConn, nil
}

func (c *ServerConn) Reject(status int, header http.Header) {
	c.answer.Do(func() {
		for k, vv := range header {
			for _, v := range vv {
				c.w.Header().Add(k, v)
			}
		}
		c.w.WriteHeader(status)
	})
}

// Masquerade answers a request that did not authenticate as the masquerade
// answers any visitor, and reports whether the listener has a masquerade.
func (c *ServerConn) Masquerade() bool {
	if c.masquerade == nil {
		return false
	}
	c.answer.Do(func() {
		// The proxy calls this, so the server learns of an abort in ServeHTTP.
		defer func() {
			if p := recover(); p == http.ErrAbortHandler {
				c.aborted = true
			} else if p != nil {
				panic(p)
			}
		}()
		c.masquerade.ServeHTTP(c.w, c.request)
	})
	return true
}

func (c *ServerConn) tunnel() *connectip.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ipConn
}

func (c *ServerConn) Read(b []byte) (int, error) {
	ipConn := c.tunnel()
	if ipConn == nil {
		return 0, io.ErrClosedPipe
	}
	return ipConn.ReadPacket(b)
}

func (c *ServerConn) Write(b []byte) (int, error) {
	ipConn := c.tunnel()
	if ipConn == nil {
		return 0, io.ErrClosedPipe
	}
	icmp, err := ipConn.WritePacket(b)
	if err != nil {
		return 0, err
	}
	if len(icmp) > 0 {
		return 0, &PacketTooBigError{ICMP: icmp}
	}
	return len(b), nil
}

func (c *ServerConn) Close() error {
	c.closeOnce.Do(func() {
		c.Reject(http.StatusInternalServerError, nil)
		if ipConn := c.tunnel(); ipConn != nil {
			ipConn.Close()
		}
		close(c.done)
	})
	return nil
}

func (c *ServerConn) LocalAddr() net.Addr {
	return c.local
}

func (c *ServerConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *ServerConn) SetDeadline(time.Time) error {
	return nil
}

func (c *ServerConn) SetReadDeadline(time.Time) error {
	return nil
}

func (c *ServerConn) SetWriteDeadline(time.Time) error {
	return nil
}
