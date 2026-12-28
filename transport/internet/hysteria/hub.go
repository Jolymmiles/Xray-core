package hysteria

import (
	"context"
	"crypto/rand"
	gotls "crypto/tls"
	goerrors "errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/stall"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type httpHandler struct {
	sync.Mutex

	ctx         context.Context
	validator   *account.Validator
	config      *Config
	masqHandler http.Handler
	requests    *RequestStreams
	quicParams  *internet.QuicParams
	addConn     internet.ConnHandler
	conn        *quic.Conn

	auth bool
	user *protocol.MemoryUser
}

func (h *httpHandler) AuthHTTP(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodPost && r.Host == URLHost && r.URL.Path == URLPath {
		h.Lock()
		defer h.Unlock()

		if h.auth {
			w.Header().Set(ResponseHeaderUDPEnabled, strconv.FormatBool(h.validator != nil))
			w.Header().Set(CommonHeaderCCRX, strconv.FormatUint(h.quicParams.BrutalDown, 10))
			w.Header().Set(CommonHeaderPadding, AuthResponsePadding.String())
			w.WriteHeader(StatusAuthOK)
			return true
		}

		auth := r.Header.Get(RequestHeaderAuth)
		remote_rx, _ := strconv.ParseUint(r.Header.Get(CommonHeaderCCRX), 10, 64)
		tx := h.quicParams.BrutalUp

		var user *protocol.MemoryUser
		var ok bool
		if h.validator != nil && h.validator.NotEmpty() {
			user = h.validator.Get(auth)
		} else if h.config.Auth != "" {
			ok = auth == h.config.Auth
		}

		if user != nil || ok {
			h.auth = true
			h.user = user

			conn := h.conn
			if user != nil {
				// The connection is authenticated once, so a removal of
				// its user closes it (docs/FORK.md). The registration ends
				// with the connection.
				if a, isAccount := user.Account.(*account.MemoryAccount); isAccount && a.Ctx != nil {
					stop := context.AfterFunc(a.Ctx, func() {
						_ = conn.CloseWithError(closeErrCodeUserRemoved, "")
					})
					context.AfterFunc(conn.Context(), func() { stop() })
				}
			}
			quicParams := h.quicParams
			switch quicParams.Congestion {
			case "reno":
			case "bbr":
				congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
			case "", "brutal":
				if remote_rx == 0 {
					congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
				} else {
					if tx > 0 {
						remote_rx = min(remote_rx, tx)
					}
					congestion.UseBrutal(conn, remote_rx, quicParams.BrutalDisableLossCompensation)
				}
			case "force-brutal":
				congestion.UseBrutal(conn, quicParams.BrutalUp, quicParams.BrutalDisableLossCompensation)
			default:
				panic(quicParams.Congestion)
			}

			if h.validator != nil {
				udpSM := &udpSessionManager{
					ctx:  ContextWithUser(h.ctx, h.user),
					conn: h.conn,
					m:    newUDPSessionMap(),

					addConn:        h.addConn,
					udpIdleTimeout: time.Duration(h.config.UdpIdleTimeout) * time.Second,
					physicalPeer:   h.conn.RemoteAddr(),
				}
				go udpSM.clean()
				go udpSM.run()
			}

			w.Header().Set(ResponseHeaderUDPEnabled, strconv.FormatBool(h.validator != nil))
			w.Header().Set(CommonHeaderCCRX, strconv.FormatUint(h.quicParams.BrutalDown, 10))
			w.Header().Set(CommonHeaderPadding, AuthResponsePadding.String())
			w.WriteHeader(StatusAuthOK)
			return true
		}
	}
	return false
}

// PassOnBrokenAnswers makes a proxy abort the visitor's stream when the site
// breaks off its answer. httputil.ReverseProxy does so only when the request
// context names a net/http server, which quic-go's does not; otherwise it ends
// the answer as if it were whole.
func PassOnBrokenAnswers(masquerade http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), http.ServerContextKey, (*http.Server)(nil))
		masquerade.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.AuthHTTP(w, r) {
		return
	}
	if r.Body != nil {
		// ReverseProxy closes it when the site has answered, which tells the visitor
		// H3_REQUEST_CANCELLED. The server says H3_NO_ERROR, as web servers do.
		r = r.WithContext(r.Context())
		r.Body = io.NopCloser(r.Body)
	}
	if strings.EqualFold(h.config.MasqType, "proxy") {
		w.Header()["Content-Type"] = nil // the server would guess one the site did not give
	}
	h.masqHandler.ServeHTTP(w, r)
}

func (h *httpHandler) StreamDispatcher(ft http3.FrameType, stream *quic.Stream, err error) (bool, error) {
	if err != nil {
		return false, nil
	}
	h.Lock()
	auth, user := h.auth, h.user
	h.Unlock()
	if ft != frameTypeData && (!auth || ft != FrameTypeTCPRequest) {
		h.requests.Add(stream) // a request may come behind a frame http3 does not know, but not behind DATA
	}
	if !auth {
		if ft != frameTypeHeaders || !strings.EqualFold(h.config.MasqType, "proxy") {
			return false, nil
		}
		state := h.conn.ConnectionState().TLS
		return h.requests.Refuse(stream, h.conn.RemoteAddr().String(), &state, h.masqHandler), nil
	}

	switch ft {
	case FrameTypeTCPRequest:
		if _, err := quicvarint.Read(quicvarint.NewReader(stream)); err != nil {
			return false, err
		}

		h.addConn(ContextWithUser(h.ctx, user), &interConn{
			stream:       stream,
			local:        h.conn.LocalAddr(),
			remote:       h.conn.RemoteAddr(),
			physicalPeer: h.conn.RemoteAddr(),

			lock: make(chan struct{}, 1),
		})
		return true, nil
	default:
		return false, nil
	}
}

var readStatelessResetKey = func(key []byte) error {
	_, err := rand.Read(key)
	return err
}

type Listener struct {
	ctx         context.Context
	validator   *account.Validator
	config      *Config
	masqHandler http.Handler
	requests    RequestStreams
	quicParams  *internet.QuicParams
	addConn     internet.ConnHandler

	pktConn    net.PacketConn
	tr         *quic.Transport
	listener   *quic.Listener
	acceptDone chan struct{}
	clients    sync.WaitGroup
	closeOnce  sync.Once
	closeErr   error
}

func (l *Listener) handleClient(conn *quic.Conn) {
	clientCtx, cancel := xctx.ContextWithParents(l.ctx, conn.Context())
	defer cancel()
	site := l.masqHandler
	if proxy, ok := site.(*httputil.ReverseProxy); ok {
		connect := ConnectProxy(proxy)
		site = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				connect.ServeHTTP(w, r)
				return
			}
			proxy.ServeHTTP(w, r)
		})
	}
	handler := &httpHandler{
		ctx:         clientCtx,
		validator:   l.validator,
		config:      l.config,
		requests:    &l.requests,
		masqHandler: l.requests.Order(stall.LimitHTTP3(PassOnBrokenAnswers(site))),
		quicParams:  l.quicParams,
		addConn:     l.addConn,
		conn:        conn,
	}
	h3s := http3.Server{
		Handler:          handler,
		StreamDispatcher: handler.StreamDispatcher,
	}
	_ = h3s.ServeQUICConn(conn)
	_ = conn.CloseWithError(closeErrCodeOK, "")
}

func (l *Listener) keepAccepting() {
	defer close(l.acceptDone)
	for {
		conn, err := l.listener.Accept(l.ctx)
		if err != nil {
			if err != quic.ErrServerClosed && l.ctx.Err() == nil {
				errors.LogErrorInner(l.ctx, err, "failed to serve hysteria")
			}
			break
		}
		l.clients.Add(1)
		go func() {
			defer l.clients.Done()
			l.handleClient(conn)
		}()
	}
}

func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.closeErr = errors.Combine(l.listener.Close(), l.tr.Close(), l.pktConn.Close())
		<-l.acceptDone
		l.clients.Wait()
	})
	return l.closeErr
}

func Listen(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	if address.Family().IsDomain() {
		return nil, errors.New("address is domain")
	}

	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tlsConfig == nil {
		return nil, errors.New("tls config is nil")
	}

	validator := ValidatorFromContext(ctx)
	config := streamSettings.ProtocolSettings.(*Config)

	if validator == nil && config.Auth == "" {
		return nil, errors.New("validator is nil")
	}

	masqHandler, err := NewMasquerade(ctx, config)
	if err != nil {
		return nil, err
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
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           MaxDatagramFrameSize,
		AssumePeerMaxDatagramFrameSize: MaxDatagramFrameSize,
		DisablePathManager:             true,
	}
	if quicParams.InitStreamReceiveWindow == 0 {
		quicConfig.InitialStreamReceiveWindow = 8388608
	}
	if quicParams.MaxStreamReceiveWindow == 0 {
		quicConfig.MaxStreamReceiveWindow = 8388608
	}
	if quicParams.InitConnReceiveWindow == 0 {
		quicConfig.InitialConnectionReceiveWindow = 8388608 * 5 / 2
	}
	if quicParams.MaxConnReceiveWindow == 0 {
		quicConfig.MaxConnectionReceiveWindow = 8388608 * 5 / 2
	}
	if quicParams.MaxIdleTimeout == 0 {
		quicConfig.MaxIdleTimeout = 30 * time.Second
	}
	if quicParams.MaxIncomingStreams == 0 {
		quicConfig.MaxIncomingStreams = 1024
	}

	pktConn, err := streamSettings.FinalMask.ListenUDP(ctx, &net.UDPAddr{IP: address.IP(), Port: int(port)})
	if err != nil {
		return nil, err
	}

	var statelessResetKey *quic.StatelessResetKey
	if !quicParams.DisableStatelessReset {
		statelessResetKey = &quic.StatelessResetKey{}
		if err := readStatelessResetKey(statelessResetKey[:]); err != nil {
			_ = pktConn.Close()
			return nil, errors.New("failed to generate Hysteria stateless reset key").Base(err)
		}
	}
	tr := internet.NewQUICTransport(pktConn, quicParams)
	tr.StatelessResetKey = statelessResetKey

	listener, err := tr.Listen(tlsConfig.GetTLSConfig(tls.WithNextProto("h3")), quicConfig)
	if err != nil {
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, err
	}

	l := &Listener{
		ctx:         ctx,
		validator:   validator,
		config:      config,
		masqHandler: masqHandler,
		quicParams:  quicParams,
		addConn:     handler,

		pktConn:    pktConn,
		tr:         tr,
		listener:   listener,
		acceptDone: make(chan struct{}),
	}

	go l.keepAccepting()

	return l, nil
}

// NewMasquerade returns the web server that answers whoever has not
// authenticated. MASQUE uses it as well.
func NewMasquerade(ctx context.Context, config *Config) (http.Handler, error) {
	var masqHandler http.Handler
	switch strings.ToLower(config.MasqType) {
	case "", "404":
		masqHandler = http.NotFoundHandler()
	case "file":
		if config.MasqFile == "" { // would be the directory Xray runs in
			return nil, errors.New("the file masquerade has no directory")
		}
		masqHandler = rejectConnect(http.FileServer(http.Dir(config.MasqFile)))
	case "proxy":
		u, err := url.Parse(config.MasqUrl)
		if err != nil {
			return nil, errors.New("invalid masquerade proxy URL") // err shows it, with a password it may have
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.DisableCompression = true // or it asks for gzip when the visitor does not
		// An HTTP/2 site sends as much ahead of a visitor who reads slowly, and he may
		// open a thousand streams. Go would take 4 MiB for each.
		transport.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: masqueradeProxyReceiveBuffer}
		switch u.Scheme {
		case "http", "https":
			if config.MasqUrlInsecure {
				if transport.TLSClientConfig == nil {
					transport.TLSClientConfig = &gotls.Config{}
				} else {
					transport.TLSClientConfig = transport.TLSClientConfig.Clone()
				}
				transport.TLSClientConfig.InsecureSkipVerify = true
			}
		case "", "unix":
			if err := validateUnixMasqueradeURL(u); err != nil {
				return nil, err
			}
			path := u.Path
			u = &url.URL{Scheme: "http", Host: "localhost"}
			dialer := &net.Dialer{Timeout: 30 * time.Second}
			transport.Proxy = nil
			transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", path)
			}
			transport.MaxIdleConns = masqueradeProxyMaxIdleConnections
			transport.MaxIdleConnsPerHost = masqueradeProxyMaxIdleConnsPerHost
		default:
			return nil, errors.New("unknown masquerade proxy scheme")
		}
		dial := transport.DialContext
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &headRecorder{Conn: conn}, nil
		}
		var own *http.Transport
		if u.Scheme == "https" {
			own = transport.Clone()
			own.MaxIdleConns = masqueradeProxyMaxIdleConnections // each request at work has one
			own.MaxIdleConnsPerHost = masqueradeProxyMaxIdleConnsPerHost
			own.Protocols = new(http.Protocols)
			own.Protocols.SetHTTP1(true)
			own.TLSNextProto = nil // the clone of one that has been set up for HTTP/2
			if own.TLSClientConfig == nil {
				own.TLSClientConfig = &gotls.Config{}
			}
			own.TLSClientConfig.NextProtos = []string{"http/1.1"}
			secure := &HTTP1Dialer{Config: own.TLSClientConfig.Clone(), Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dial(ctx, network, addr)
				if conn, ok := conn.(*net.TCPConn); ok {
					conn.SetReadBuffer(masqueradeProxyReceiveBuffer) // or Linux takes megabytes as well
				}
				return conn, err
			}}
			own.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(ctx, siteDialTimeout)
				defer cancel()
				conn, err := secure.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &headRecorder{Conn: conn}, nil
			}
		}
		masqHandler = &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL.RawQuery = pr.In.URL.RawQuery // without what Go cannot parse until here
				pr.SetURL(u)
				if pr.In.URL.Path == "*" { // of the server as a whole, which SetURL makes "/*"
					pr.Out.URL.Path, pr.Out.URL.RawPath, pr.Out.URL.RawQuery = "*", "", pr.In.URL.RawQuery
				}
				keepPath(pr, u, transport.Proxy)
				if !config.MasqUrlRewriteHost {
					pr.Out.Host = pr.In.Host
					if pr.Out.Host == "" { // or Go names the site's own address
						pr.Out.Host = "localhost"
						if pr.In.TLS != nil && pr.In.TLS.ServerName != "" {
							pr.Out.Host = pr.In.TLS.ServerName
						}
					}
				}
				if config.MasqUrlXForwarded {
					pr.SetXForwarded()
				}
			},
			Transport:     siteTransport{Transport: transport, own: own, onlyHTTP2: new(recently)},
			FlushInterval: masqueradeProxyFlushInterval,
			BufferPool:    newMasqueradeProxyBufferPool(),
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if goerrors.Is(err, errMalformedBody) && r.ProtoMajor == 1 { // as a web server; what follows cannot be read
					w.Header().Set("Connection", "close")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if goerrors.Is(err, errVisitorBody) || goerrors.Is(err, errMalformedBody) {
					panic(http.ErrAbortHandler) // the site did not fail
				}
				errors.LogErrorInner(ctx, err, "HTTP reverse proxy error")
				if hungUp(err) {
					HangUp(w)
				}
				w.WriteHeader(http.StatusBadGateway)
			},
		}
	case "string":
		status := int(config.MasqStringStatusCode)
		if status < http.StatusOK { // none, or one that another would have to follow
			status = http.StatusOK
		}
		masqHandler = rejectConnect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, v := range config.MasqStringHeaders {
				w.Header().Set(k, v)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(config.MasqString))
		}))
	default:
		return nil, errors.New("unknown masq type")
	}
	return masqHandler, nil
}

// rejectConnect answers CONNECT with 405, as a web server that is no forward
// proxy does: the string and file masquerades ignore the method, and their
// 200 reads as an established tunnel to a prober (Hysteria 2.14.1,
// apernet/hysteria#1744). For the proxy masquerade ConnectProxy
// gives the answer of the site.
func rejectConnect(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// validateUnixMasqueradeURL accepts the masquerade proxy URLs Hysteria 2.12.2
// maps to a Unix socket: unix:///path or an absolute path without a scheme.
func validateUnixMasqueradeURL(u *url.URL) error {
	switch {
	case u.Scheme == "" && u.Path != "" && !strings.HasPrefix(u.Path, "/"):
		return errors.New("unknown masquerade proxy scheme")
	case u.Opaque != "":
		return errors.New("invalid unix socket URL: path must be absolute")
	case u.User != nil:
		return errors.New("invalid unix socket URL: userinfo is not supported")
	case u.Host != "":
		return errors.New("invalid unix socket URL: host must be empty")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return errors.New("invalid unix socket URL: query and fragment are not supported")
	case u.Path == "":
		return errors.New("empty unix socket path")
	case !strings.HasPrefix(u.Path, "/"):
		return errors.New("invalid unix socket URL: path must be absolute")
	}
	return nil
}

const (
	siteDialTimeout = 30 * time.Second // with the TLS handshake
	// What a slow site has sent so far does not wait for the rest.
	masqueradeProxyFlushInterval       = 10 * time.Millisecond
	masqueradeProxyBufferSize          = 32 * 1024
	masqueradeProxyReceiveBuffer       = 128 * 1024
	masqueradeProxyMaxIdleConnections  = 100
	masqueradeProxyMaxIdleConnsPerHost = 32
)

type masqueradeProxyBufferPool struct {
	pool sync.Pool
}

func newMasqueradeProxyBufferPool() *masqueradeProxyBufferPool {
	return &masqueradeProxyBufferPool{
		pool: sync.Pool{
			New: func() any {
				return make([]byte, masqueradeProxyBufferSize)
			},
		},
	}
}

func (p *masqueradeProxyBufferPool) Get() []byte {
	return p.pool.Get().([]byte)
}

func (p *masqueradeProxyBufferPool) Put(buf []byte) {
	if cap(buf) < masqueradeProxyBufferSize {
		return
	}
	p.pool.Put(buf[:masqueradeProxyBufferSize])
}
