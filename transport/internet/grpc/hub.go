package grpc

import (
	"bufio"
	"context"
	gotls "crypto/tls"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
	http_proto "github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// closeTimeout is how long one write may wait for the client after the
// connection is closed.
var closeTimeout = 30 * time.Second

// idleTimeout is how long a connection may stay without a call. It is longer
// than that of Xray's client, which so closes first and never opens a call on a
// connection that is being closed.
var idleTimeout = net.ConnIdleTimeout + 30*time.Second

// idleConns closes the connections without a call, in place of
// http.Server.IdleTimeout: net/http starts that timer anew when a connection
// ends with a call open, and it then holds the closed connection in memory until
// it has passed.
type idleConns struct {
	timeout time.Duration
	mu      sync.Mutex
	timers  map[net.Conn]*time.Timer
}

// connState is a hook for http.Server.ConnState. The last state is StateClosed.
func (c *idleConns) connState(conn net.Conn, state http.ConnState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	timer := c.timers[conn]
	switch {
	case state == http.StateIdle && timer == nil:
		c.timers[conn] = time.AfterFunc(c.timeout, func() { _ = conn.Close() })
	case state == http.StateIdle:
		timer.Reset(c.timeout)
	case timer != nil:
		timer.Stop()
		if state == http.StateClosed {
			delete(c.timers, conn)
		}
	}
}

type Listener struct {
	ctx                  context.Context
	handler              internet.ConnHandler
	listener             net.Listener
	server               http.Server
	trustedXForwardedFor []string
	tun                  string
	tunMulti             string
	closeTimeout         time.Duration
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Anything but a call gets the answer of an unknown path on every path.
	if r.RequestURI != l.tun && r.RequestURI != l.tunMulti || r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
		errors.LogInfo(l.ctx, "unknown gRPC request ", r.Method, " ", r.RequestURI, " from ", r.RemoteAddr)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/grpc")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()

	ctx, cancel := xctx.ContextWithParents(l.ctx, r.Context())
	defer cancel()
	pipeReader, pipeWriter := pipe.New(pipe.WithSizeLimit(64 << 10))
	context.AfterFunc(ctx, pipeReader.Interrupt)

	end := &streamEnd{body: r.Body, response: http.NewResponseController(w), timeout: l.closeTimeout}
	defer end.stop()

	remoteAddr, err := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	if err != nil {
		remoteAddr = &net.TCPAddr{IP: []byte{0, 0, 0, 0}}
	}
	conn := cnc.NewConnection(
		cnc.ConnectionInputMulti(&writer{pipeWriter}),
		cnc.ConnectionOutputMulti(&reader{Reader: bufio.NewReaderSize(r.Body, 16<<10)}),
		cnc.ConnectionOnClose(end),
		cnc.ConnectionRemoteAddr(http_proto.ApplyTrustedXForwardedFor(r.Header, l.trustedXForwardedFor, remoteAddr)),
		cnc.ConnectionLocalAddr(r.Context().Value(http.LocalAddrContextKey).(net.Addr)),
	)
	physicalPeer, hasPhysicalPeer := internet.PhysicalPeerFromContext(r.Context())
	acceptedProxyPeer, hasAcceptedProxyPeer := internet.AcceptedProxyPeerFromContext(r.Context())
	if hasPhysicalPeer || hasAcceptedProxyPeer {
		conn = net.WithPeerProvenance(physicalPeer, acceptedProxyPeer, conn)
	}
	// The handler returns only when the session ends, and that needs the writes
	// of the loop below (docs/FORK.md).
	go l.handler(ctx, conn)

	for {
		mb, err := pipeReader.ReadMultiBuffer()
		if err != nil {
			break
		}
		b := bytespool.Alloc(mb.Len()) // one Write is much faster than many small ones
		n := mb.Copy(b)
		buf.ReleaseMulti(mb)
		err = end.write(w, b[:n])
		bytespool.Free(b)
		if err != nil {
			break
		}
		w.(http.Flusher).Flush()
	}
	w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
}

// streamEnd ends the stream of a closed connection: its read at once, and its
// writes when the client has taken nothing for closeTimeout.
type streamEnd struct {
	body     io.Closer
	response *http.ResponseController
	timeout  time.Duration

	mu      sync.Mutex
	timer   *time.Timer
	stopped bool // the response must not be used any more
}

func (e *streamEnd) Close() error {
	e.mu.Lock()
	if e.timer == nil && !e.stopped {
		e.timer = time.AfterFunc(e.timeout, func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			if !e.stopped {
				_ = e.response.SetWriteDeadline(time.Now())
			}
		})
	}
	e.mu.Unlock()
	return e.body.Close()
}

// closing reports whether the connection is closed, and if so gives the next
// write its full time.
func (e *streamEnd) closing() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.timer != nil {
		e.timer.Reset(e.timeout)
	}
	return e.timer != nil
}

// write writes b, after Close in parts that a slow client takes in time.
func (e *streamEnd) write(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n := len(b)
		if e.closing() {
			n = min(n, 16<<10)
		}
		if _, err := w.Write(b[:n]); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func (e *streamEnd) stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopped = true
	if e.timer != nil {
		e.timer.Stop()
	}
}

func (l *Listener) Close() error {
	err := l.server.Close()
	// Serve may not have registered the listener with the server yet.
	l.listener.Close()
	return err
}

func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

func Listen(ctx context.Context, address net.Address, port net.Port, settings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	grpcSettings := settings.ProtocolSettings.(*Config)
	var addr net.Addr
	if port == 0 {
		addr = &net.UnixAddr{Name: address.Domain(), Net: "unix"}
	} else {
		addr = &net.TCPAddr{IP: address.IP(), Port: int(port)}
	}
	listener, err := settings.FinalMask.ListenTCP(ctx, addr)
	if err != nil {
		return nil, err
	}
	if config := reality.ConfigFromStreamSettings(settings); config != nil {
		listener = goreality.NewListener(listener, config.GetREALITYConfig())
	}
	if config := tls.ConfigFromStreamSettings(settings); config != nil {
		tlsConfig := config.GetTLSConfig()
		tlsConfig.NextProtos = []string{"h2"}
		listener = gotls.NewListener(listener, tlsConfig)
	}

	service := "/" + grpcSettings.getServiceName() + "/"
	l := &Listener{
		ctx:      ctx,
		handler:  handler,
		listener: internet.NewOnceCloseListener(listener),
		tun:      service + grpcSettings.getTunStreamName(),
		tunMulti: service + grpcSettings.getTunMultiStreamName(),

		closeTimeout: closeTimeout,
	}
	if settings.SocketSettings != nil {
		l.trustedXForwardedFor = settings.SocketSettings.TrustedXForwardedFor
		if settings.SocketSettings.AcceptProxyProtocol {
			errors.LogWarning(ctx, "accepting PROXY protocol")
		}
	}

	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true) // also for REALITY
	l.server = http.Server{
		Handler:           l,
		Protocols:         protocols,
		ReadHeaderTimeout: 4 * time.Second,
		ConnState:         (&idleConns{timeout: idleTimeout, timers: make(map[net.Conn]*time.Timer)}).connState,
		ConnContext:       internet.ContextWithPhysicalPeer,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          1 << 20, // old clients have only one connection
			MaxReceiveBufferPerStream:     6 << 20, // same as the client, 1 MiB per RTT is slow
			MaxReceiveBufferPerConnection: 1 << 30, // so that stalled uploads don't stop the others
			SendPingTimeout:               time.Duration(grpcSettings.IdleTimeout) * time.Second,
			PingTimeout:                   time.Duration(grpcSettings.HealthCheckTimeout) * time.Second,
		},
	}

	errors.LogDebug(ctx, "gRPC listen for tun `", l.tun, "` multi tun `", l.tunMulti, "`")
	go func() {
		if err := l.server.Serve(l.listener); err != nil {
			errors.LogInfoInner(ctx, err, "Listener for gRPC ended")
		}
	}()

	return l, nil
}
