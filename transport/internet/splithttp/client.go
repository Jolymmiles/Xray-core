package splithttp

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"io"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal/done"
)

// interface to abstract between use of browser dialer, vs net/http
type DialerClient interface {
	IsClosed() bool

	// ctx, url, sessionId, body, uploadOnly
	OpenStream(context.Context, string, string, io.Reader, bool) (io.ReadCloser, net.Addr, net.Addr, error)

	// ctx, url, sessionId, seqStr, body, contentLength
	PostPacket(context.Context, string, string, string, buf.MultiBuffer) error
}

// implements splithttp.DialerClient in terms of direct network connections
type DefaultDialerClient struct {
	ctx             context.Context
	cancel          context.CancelFunc
	transportConfig *Config
	client          *http.Client
	closed          atomic.Bool

	// Raw HTTP/1.1 connections for packet-up.
	uploadRawPool interface {
		Get() any
		Put(any)
	}
	dialUploadConn http2.DialFunc
}

func (c *DefaultDialerClient) IsClosed() bool {
	return c.closed.Load()
}

func (c *DefaultDialerClient) OpenStream(ctx context.Context, url string, sessionId string, body io.Reader, uploadOnly bool) (wrc io.ReadCloser, remoteAddr, localAddr net.Addr, err error) {
	// this is done when the TCP/UDP connection to the server was established,
	// and we can unblock the Dial function and print correct net addresses in
	// logs
	gotConn := done.New()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(connInfo httptrace.GotConnInfo) {
			remoteAddr = connInfo.Conn.RemoteAddr()
			localAddr = connInfo.Conn.LocalAddr()
			gotConn.Close()
		},
	})

	method := "GET" // stream-down
	if body != nil {
		method = c.transportConfig.GetNormalizedUplinkHTTPMethod() // stream-up/one
	}
	reqCtx, cancelReq := xctx.ContextWithParents(context.WithoutCancel(ctx), c.ctx)
	req, err := http.NewRequestWithContext(reqCtx, method, url, body)
	if err != nil {
		cancelReq()
		errors.LogInfoInner(ctx, err, "failed to create HTTP request for "+url)
		return nil, nil, nil, err
	}
	c.transportConfig.FillStreamRequest(req, sessionId, "")

	wrc = &WaitReadCloser{wait: done.New(), cancel: cancelReq}
	go func() {
		resp, err := c.client.Do(req)
		if err != nil {
			if !uploadOnly { // stream-down is enough
				c.closed.Store(true)
				errors.LogInfoInner(ctx, err, "failed to "+method+" "+url)
			}
			gotConn.Close()
			common.Close(body)
			wrc.Close()
			return
		}
		if resp.StatusCode != 200 && !uploadOnly {
			errors.LogInfo(ctx, "unexpected status ", resp.StatusCode)
		}
		if resp.StatusCode != 200 || uploadOnly { // stream-up
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close() // if it is called immediately, the upload will be interrupted also
			common.Close(body)
			wrc.Close()
			return
		}
		wrc.(*WaitReadCloser).Set(resp.Body)
	}()

	<-gotConn.Wait()
	return
}

func (c *DefaultDialerClient) PostPacket(ctx context.Context, url string, sessionId string, seqStr string, payload buf.MultiBuffer) error {
	method := c.transportConfig.GetNormalizedUplinkHTTPMethod()
	reqCtx, cancelReq := xctx.ContextWithParents(context.WithoutCancel(ctx), c.ctx)
	// An HTTP/1.1 post only serializes its request: its socket has a context
	// of its own (dialPooledUploadConn).
	defer cancelReq()
	req, err := http.NewRequestWithContext(reqCtx, method, url, nil)
	if err != nil {
		buf.ReleaseMulti(payload)
		return err
	}
	// FillPacketRequest copies the payload and releases it.
	c.transportConfig.FillPacketRequest(req, sessionId, seqStr, payload)

	dialH1 := c.dialUploadConn
	if t, ok := c.client.Transport.(*http2.ALPNTransport); ok {
		dialH1, err = t.HTTP1Dialer(req.Context())
		if err != nil {
			c.closed.Store(true)
			return err
		}
	}

	if dialH1 == nil {
		resp, err := c.client.Do(req)
		if err != nil {
			c.closed.Store(true)
			return err
		}

		io.Copy(io.Discard, resp.Body)
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			return errors.New("bad status code:", resp.Status)
		}
	} else {
		// The client's context closes its pooled sockets from AfterFunc
		// goroutines: a post after Close must not reach the server on one
		// still open.
		if err := c.ctx.Err(); err != nil {
			return err
		}
		// The request is only serialized; its connection comes from the pool
		// or from dialPooledUploadConn, and lives with the client.
		// stringify the entire HTTP/1.1 request so it can be
		// safely retried. if instead req.Write is called multiple
		// times, the body is already drained after the first
		// request
		requestBuff := new(bytes.Buffer)
		requestBuff.Grow(512 + int(req.ContentLength))
		common.Must(req.Write(requestBuff))

		var uploadConn any
		var h1UploadConn *H1Conn

		for {
			uploadConn = c.uploadRawPool.Get()
			newConnection := uploadConn == nil
			if newConnection {
				newConn, err := c.dialPooledUploadConn(ctx, dialH1)
				if err != nil {
					return err
				}
				h1UploadConn = NewH1Conn(newConn)
				// sync.Pool drops an idle socket at a GC without closing
				// it, and the client's registration keeps the socket
				// reachable: close it once nothing holds its wrapper.
				runtime.AddCleanup(h1UploadConn, func(conn net.Conn) { _ = conn.Close() }, newConn)
				uploadConn = h1UploadConn
			} else {
				h1UploadConn = uploadConn.(*H1Conn)
			}

			// The socket's reader stops at a refused or broken response or
			// when the socket ends; a socket that ended with every request
			// answered leaves the pool for another.
			if h1UploadConn.ended() {
				h1UploadConn.stop()
				if err := c.h1UploadFailed(h1UploadConn); err != nil {
					return err
				}
				if newConnection {
					return errors.New("XHTTP: HTTP/1.1 upload socket ended before its first post")
				}
				continue
			}

			_, err := h1UploadConn.Write(requestBuff.Bytes())
			// if the write failed, we try another connection from
			// the pool, until the write on a new connection fails.
			// failed writes to a pooled connection are normal when
			// the connection has been closed in the meantime.
			if err == nil {
				h1UploadConn.written++
				break
			}
			// The socket leaves the pool: release it and its registration.
			// A refusal or broken response that ended it is the post's error.
			h1UploadConn.stop()
			if err := c.h1UploadFailed(h1UploadConn); err != nil {
				return err
			}
			if newConnection {
				return err
			}
		}

		c.uploadRawPool.Put(uploadConn)
	}

	return nil
}

// dialPooledUploadConn dials an HTTP/1.1 upload socket for the pool. The
// socket outlives the post that dials it: closing the client closes it,
// pooled or in a write, and closing the socket releases its registration.
func (c *DefaultDialerClient) dialPooledUploadConn(ctx context.Context, dial http2.DialFunc) (net.Conn, error) {
	connCtx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), c.ctx)
	conn, err := dial(connCtx)
	if err != nil {
		cancel()
		return nil, err
	}
	pooled := &pooledUploadConn{Conn: conn}
	// Through the wrapper's socket guard, so the socket closes once whichever
	// of the client, a failed write and the cleanup of its dropped H1Conn
	// closes it first. The callback can run before AfterFunc returns: it
	// must not reach release, set below.
	stop := context.AfterFunc(connCtx, func() { _ = pooled.closeSocket() })
	pooled.release = func() {
		stop()
		cancel()
	}
	return pooled, nil
}

// pooledUploadConn releases the client registration of its socket on Close.
// The client, a failed write and the cleanup of its dropped wrapper can all
// close it.
type pooledUploadConn struct {
	net.Conn
	release    func()
	socketOnce sync.Once
	socketErr  error
}

// closeSocket closes the socket once.
func (c *pooledUploadConn) closeSocket() error {
	c.socketOnce.Do(func() { c.socketErr = c.Conn.Close() })
	return c.socketErr
}

func (c *pooledUploadConn) Close() error {
	c.release()
	return c.closeSocket()
}

func (c *DefaultDialerClient) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	c.client.CloseIdleConnections()
	transport := c.client.Transport
	if h3Transport, ok := transport.(*http3.Transport); ok {
		h3Transport.Close()
	}
	return nil
}

type WaitReadCloser struct {
	wait   *done.Instance
	cancel context.CancelFunc
	reader atomic.Pointer[io.ReadCloser]
}

func (w *WaitReadCloser) Set(rc io.ReadCloser) {
	w.reader.Store(&rc)
	if w.wait.Done() {
		if p := w.reader.Swap(nil); p != nil {
			(*p).Close()
		}
	}
	w.wait.Close()
}

func (w *WaitReadCloser) Read(b []byte) (int, error) {
	rc := w.reader.Load()
	if rc == nil {
		<-w.wait.Wait()
		if rc = w.reader.Load(); rc == nil {
			return 0, io.ErrClosedPipe
		}
	}
	return (*rc).Read(b)
}

func (w *WaitReadCloser) Close() error {
	w.wait.Close()
	if w.cancel != nil {
		w.cancel()
	}
	if p := w.reader.Swap(nil); p != nil {
		return (*p).Close()
	}
	return nil
}

// clientOwnedConn is a connection of the client's HTTP transport. It closes
// with the client's context: the client's Close cancels its requests and
// sweeps idle connections. The sweep can still see an active stream before
// the HTTP/2 writer sends its reset and forgets the stream. A pending reset
// acknowledgement counts against admission but does not block idle close.
type clientOwnedConn struct {
	net.Conn
	release   func() bool
	closeOnce sync.Once
	closeErr  error
}

// ownByClient registers conn on the client's context ctx. It keeps the TLS state
// of tlsConn, the TLS connection under conn or conn itself, which net/http and
// the ALPN negotiation read.
func ownByClient(ctx context.Context, conn, tlsConn net.Conn) net.Conn {
	owned := &clientOwnedConn{Conn: conn}
	// The callback can run before AfterFunc returns: it must not reach
	// release, set by the assignment.
	owned.release = context.AfterFunc(ctx, func() { _ = owned.closeConn() })
	if tlsConn, ok := tlsConn.(tlsStateConn); ok {
		return clientOwnedTLSConn{clientOwnedConn: owned, tls: tlsConn}
	}
	return owned
}

// closeConn closes the connection once, through its own Close, as the
// transport would: a crypto/tls connection sends its close_notify, a uTLS one,
// as Chrome, none.
func (c *clientOwnedConn) closeConn() error {
	c.closeOnce.Do(func() { c.closeErr = c.Conn.Close() })
	return c.closeErr
}

func (c *clientOwnedConn) Close() error {
	c.release()
	return c.closeConn()
}

// tlsStateConn is the TLS side of a connection that net/http reads.
type tlsStateConn interface {
	ConnectionState() gotls.ConnectionState
	HandshakeContext(context.Context) error
}

type clientOwnedTLSConn struct {
	*clientOwnedConn
	tls tlsStateConn
}

func (c clientOwnedTLSConn) ConnectionState() gotls.ConnectionState {
	return c.tls.ConnectionState()
}

func (c clientOwnedTLSConn) HandshakeContext(ctx context.Context) error {
	return c.tls.HandshakeContext(ctx)
}

// h1UploadFailed reports what ended a stopped HTTP/1.1 upload socket, if it
// ends the upload. A broken socket also retires the client, as a failed
// HTTP/2 round trip does.
func (c *DefaultDialerClient) h1UploadFailed(conn *H1Conn) error {
	failure := conn.endedError()
	if failure == nil {
		return nil
	}
	if failure.broken {
		c.closed.Store(true)
	}
	return failure
}
