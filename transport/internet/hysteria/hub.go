package hysteria

import (
	"context"
	"crypto/rand"
	gotls "crypto/tls"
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
	"github.com/xtls/xray-core/transport/internet/tls"
)

type httpHandler struct {
	sync.Mutex

	ctx         context.Context
	validator   *account.Validator
	config      *Config
	masqHandler http.Handler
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

func (h *httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.AuthHTTP(w, r) {
		return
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
	if !auth {
		return false, nil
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

// tellTimeout is how long a listener that closes may take to tell its clients.
const tellTimeout = time.Second

type Listener struct {
	ctx         context.Context
	validator   *account.Validator
	config      *Config
	masqHandler http.Handler
	quicParams  *internet.QuicParams
	addConn     internet.ConnHandler

	pktConn    net.PacketConn
	tr         *quic.Transport
	listener   *quic.Listener
	acceptDone chan struct{}
	clients    sync.WaitGroup
	closing    context.Context // done once Close tells the clients
	tellAll    context.CancelFunc
	untold     sync.WaitGroup // connections that Close has to tell
	closeOnce  sync.Once
	closeErr   error
}

func (l *Listener) handleClient(conn *quic.Conn) {
	clientCtx, cancel := xctx.ContextWithParents(l.ctx, conn.Context())
	defer cancel()
	handler := &httpHandler{
		ctx:         clientCtx,
		validator:   l.validator,
		config:      l.config,
		masqHandler: l.masqHandler,
		quicParams:  l.quicParams,
		addConn:     l.addConn,
		conn:        conn,
	}
	h3s := http3.Server{
		Handler:          handler,
		StreamDispatcher: handler.StreamDispatcher,
	}
	stop := context.AfterFunc(l.closing, func() {
		defer l.untold.Done()
		_ = conn.CloseWithError(closeErrCodeOK, "")
	})
	_ = h3s.ServeQUICConn(conn)
	_ = conn.CloseWithError(closeErrCodeOK, "")
	if stop() {
		l.untold.Done()
	}
}

func (l *Listener) keepAccepting() {
	defer close(l.acceptDone)
	for {
		// Close ends this, not l.ctx, which its worker cancels first: the
		// connections still in the queue are to be told too.
		conn, err := l.listener.Accept(context.Background())
		if err != nil {
			if err != quic.ErrServerClosed && l.ctx.Err() == nil {
				errors.LogErrorInner(l.ctx, err, "failed to serve hysteria")
			}
			break
		}
		l.clients.Add(1)
		l.untold.Add(1)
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
		err := l.listener.Close()
		<-l.acceptDone
		// The transport drops its connections without a word, and their peers
		// would wait for the idle timeout.
		l.tellAll()
		// The noise mask may hold that back for minutes, and the transport
		// waits for it too. The end of the socket ends both.
		closeSocket := sync.OnceValue(l.pktConn.Close)
		tooLong := time.AfterFunc(tellTimeout, func() { _ = closeSocket() })
		l.untold.Wait()
		l.closeErr = errors.Combine(err, l.tr.Close(), closeSocket())
		tooLong.Stop()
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

	var masqHandler http.Handler
	switch strings.ToLower(config.MasqType) {
	case "", "404":
		masqHandler = http.NotFoundHandler()
	case "file":
		masqHandler = rejectConnect(http.FileServer(http.Dir(config.MasqFile)))
	case "proxy":
		u, err := url.Parse(config.MasqUrl)
		if err != nil {
			return nil, err
		}
		transport := http.DefaultTransport.(*http.Transport)
		switch u.Scheme {
		case "http", "https":
			if config.MasqUrlInsecure {
				transport = transport.Clone()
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
			transport = transport.Clone()
			transport.Proxy = nil
			transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", path)
			}
			transport.MaxIdleConns = masqueradeProxyMaxIdleConnections
			transport.MaxIdleConnsPerHost = masqueradeProxyMaxIdleConnsPerHost
		default:
			return nil, errors.New("unknown masquerade proxy scheme")
		}
		masqHandler = &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(u)
				if !config.MasqUrlRewriteHost {
					pr.Out.Host = pr.In.Host
				}
				if config.MasqUrlXForwarded {
					pr.SetXForwarded()
				}
			},
			Transport:  transport,
			BufferPool: newMasqueradeProxyBufferPool(),
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				errors.LogErrorInner(ctx, err, "HTTP reverse proxy error")
				w.WriteHeader(http.StatusBadGateway)
			},
		}
	case "string":
		masqHandler = rejectConnect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, v := range config.MasqStringHeaders {
				w.Header().Set(k, v)
			}
			if config.MasqStringStatusCode != 0 {
				w.WriteHeader(int(config.MasqStringStatusCode))
			} else {
				w.WriteHeader(http.StatusOK)
			}
			_, _ = w.Write([]byte(config.MasqString))
		}))
	default:
		return nil, errors.New("unknown masq type")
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

	closing, tellAll := context.WithCancel(context.Background())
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
		closing:    closing,
		tellAll:    tellAll,
	}

	go l.keepAccepting()

	return l, nil
}

// rejectConnect answers CONNECT with 405, as a web server that is no forward
// proxy does: the string and file masquerades ignore the method, and their
// 200 reads as an established tunnel to a prober (Hysteria 2.14.1,
// apernet/hysteria#1744). The proxy masquerade answers 502 with an empty body
// whatever the site would say: httputil.ReverseProxy refuses CONNECT before it
// dials and calls its error handler, as in Hysteria 2.14.1.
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
	masqueradeProxyBufferSize          = 32 * 1024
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
