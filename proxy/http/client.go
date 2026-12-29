package http

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"text/template"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type Client struct {
	parent        *proxyman.Handler
	server        *protocol.ServerSpec
	policyManager *policy.Instance
	header        []*Header

	cachedH2Mu sync.Mutex
	cachedH2   *h2Conn
	// ownedH2 holds each HTTP/2 connection this client dialed and has not
	// seen closed. A concurrent dial or a full cached connection replaces
	// cachedH2; Close must still reach the connection it replaced.
	ownedH2 []*h2Conn
	closed  bool
}

// http2IdleConnTimeout closes an HTTP/2 proxy connection that has had no
// tunnel for that long, as the XHTTP client's connections close.
var http2IdleConnTimeout = net.ConnIdleTimeout

// h2Conn is an HTTP/2 connection to the proxy. The client counts its tunnels
// and closes it once it has had none for http2IdleConnTimeout, not net/http:
// its RoundTrip stops the connection's idle timer, then refuses a connection
// idle past the timeout without starting the timer again.
type h2Conn struct {
	rawConn net.Conn
	h2Conn  *http2.ClientConn

	// Under the client's cachedH2Mu. tunnels counts a CONNECT in flight too;
	// idleGen tells the idle close of the latest idle spell from an older one.
	tunnels int
	idle    *time.Timer
	idleGen uint64
	closed  bool
}

// markClosed runs under cachedH2Mu. Stop an existing timer and prevent a
// tunnel released after pruning or shutdown from starting another one.
func (conn *h2Conn) markClosed() {
	conn.closed = true
	if conn.idle != nil {
		conn.idle.Stop()
	}
}

// Close implements common.Closable.
func (c *Client) Close() error {
	c.cachedH2Mu.Lock()
	c.closed = true
	owned := c.ownedH2
	c.ownedH2 = nil
	c.cachedH2 = nil
	for _, conn := range owned {
		conn.markClosed()
	}
	c.cachedH2Mu.Unlock()
	var errs []error
	for _, conn := range owned {
		if err := conn.h2Conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Combine(errs...)
}

// own records a connection the client dialed, once the proxy has accepted
// its first CONNECT, for Close, and caches it. It refuses one once Close has
// run, and marks it closed so its tunnel's release starts no idle close.
func (c *Client) own(conn *h2Conn) bool {
	c.cachedH2Mu.Lock()
	defer c.cachedH2Mu.Unlock()
	if c.closed {
		conn.markClosed()
		return false
	}
	c.ownedH2 = slices.DeleteFunc(c.ownedH2, func(owned *h2Conn) bool {
		if !owned.closed && !owned.h2Conn.State().Closed {
			return false
		}
		owned.markClosed()
		return true
	})
	c.ownedH2 = append(c.ownedH2, conn)
	c.cachedH2 = conn
	return true
}

// acquireCached counts a tunnel on the cached connection if it can take a
// stream. From then on the idle close leaves the connection alone until
// releaseTunnel.
func (c *Client) acquireCached() *h2Conn {
	c.cachedH2Mu.Lock()
	defer c.cachedH2Mu.Unlock()
	conn := c.cachedH2
	if conn == nil || conn.closed || !conn.h2Conn.CanTakeNewRequest() {
		return nil
	}
	conn.tunnels++
	conn.idleGen++
	if conn.idle != nil {
		conn.idle.Stop()
	}
	return conn
}

// releaseTunnel ends a tunnel on conn. The last one starts its idle close.
func (c *Client) releaseTunnel(conn *h2Conn) {
	c.cachedH2Mu.Lock()
	defer c.cachedH2Mu.Unlock()
	conn.tunnels--
	if conn.tunnels > 0 || conn.closed {
		return
	}
	conn.idleGen++
	gen := conn.idleGen
	if conn.idle != nil {
		conn.idle.Stop()
	}
	conn.idle = time.AfterFunc(http2IdleConnTimeout, func() { c.closeIdle(conn, gen) })
}

// closeIdle closes conn if it has had no tunnel since the idle spell gen
// began: a later tunnel or idle spell makes gen stale.
func (c *Client) closeIdle(conn *h2Conn, gen uint64) {
	c.cachedH2Mu.Lock()
	if conn.closed || conn.tunnels > 0 || conn.idleGen != gen {
		c.cachedH2Mu.Unlock()
		return
	}
	conn.closed = true
	if c.cachedH2 == conn {
		c.cachedH2 = nil
	}
	c.ownedH2 = slices.DeleteFunc(c.ownedH2, func(owned *h2Conn) bool {
		return owned == conn
	})
	c.cachedH2Mu.Unlock()
	_ = conn.h2Conn.Close()
}

// NewClient create a new http client based on the given config.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	instance := runtime.MustFromContext(ctx)
	if config.Server == nil {
		return nil, errors.New(`no target server found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	return &Client{
		parent:        proxyman.FromContext(ctx),
		server:        server,
		policyManager: instance.Policy,
		header:        config.Header,
	}, nil
}

// Process implements proxy.Outbound.Process. We first create a socket tunnel via HTTP CONNECT method, then redirect all inbound traffic to that tunnel.
func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified.")
	}
	ob.Name = "http"
	ob.CanSpliceCopy = 2
	target := ob.Target
	targetAddr := target.NetAddr()

	if target.Network == net.Network_UDP {
		return errors.New("UDP is not supported by HTTP outbound")
	}

	server := c.server
	dest := server.Destination
	user := server.User
	var conn stat.Connection

	// Don't wait forever: server-first protocols (SMTP, FTP, MySQL...) send nothing until the server greets.
	// The dispatcher gives a reader a timeout only where sniffing or user stats
	// need one, so give it one here otherwise. A read the timeout leaves pending
	// ends inside the wrapper, so the request is copied through it as well.
	reader, ok := link.Reader.(buf.TimeoutReader)
	if !ok {
		wrapper := &buf.TimeoutWrapperReader{Reader: link.Reader}
		// Abandon releases a read an early return left pending when it
		// ends, and ends a copy still waiting on it when Process returns
		// first (docs/FORK.md).
		defer wrapper.Abandon()
		reader = wrapper
	}
	mbuf, firstErr := reader.ReadMultiBufferTimeout(time.Millisecond * 500)
	// A first read may fail after it returned data, which goes with the
	// request header: the copy below then returns the error and reads no
	// more (docs/FORK.md). After EOF the copy reads EOF again.
	var readErr error
	if firstErr != nil && firstErr != buf.ErrReadTimeout && errors.Cause(firstErr) != io.EOF {
		readErr = firstErr
	}
	len := mbuf.Len()
	firstPayload := bytespool.Alloc(len)
	mbuf, _ = buf.SplitBytes(mbuf, firstPayload)
	firstPayload = firstPayload[:len]

	buf.ReleaseMulti(mbuf)
	defer bytespool.Free(firstPayload)

	header, err := fillRequestHeader(ctx, c.header)
	if err != nil {
		return errors.New("failed to fill out header").Base(err)
	}

	if err := retry.ExponentialBackoff(5, 100).On(func() error {
		netConn, err := c.setUpHTTPTunnel(ctx, dest, targetAddr, user, header, firstPayload)
		if netConn != nil {
			if _, ok := netConn.(*http2Conn); !ok {
				if _, err := netConn.Write(firstPayload); err != nil {
					netConn.Close()
					return err
				}
			}
			conn = stat.Connection(netConn)
		}
		return err
	}); err != nil {
		return errors.New("failed to find an available destination").Base(err)
	}

	defer func() {
		if err := conn.Close(); err != nil {
			errors.LogInfoInner(ctx, err, "failed to closed connection")
		}
	}()

	p := c.policyManager.ForLevel(0)
	if user != nil {
		p = c.policyManager.ForLevel(user.Level)
	}

	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, p.Timeouts.ConnectionIdle)

	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		if readErr != nil {
			return readErr
		}
		return buf.Copy(reader, buf.NewWriter(conn), buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		ob.CanSpliceCopy = 1
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
	}

	requestDoneAndCloseWrite := task.OnSuccess(requestFunc, func() error {
		return stat.TryCloseWrite(conn)
	})
	responseDonePost := task.OnSuccessClose(responseFunc, link.Writer)
	if err := task.Run(ctx, requestDoneAndCloseWrite, responseDonePost); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

// fillRequestHeader will fill out the template of the headers
func fillRequestHeader(ctx context.Context, header []*Header) ([]*Header, error) {
	if len(header) == 0 {
		return header, nil
	}

	inbound := session.InboundFromContext(ctx)
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]

	var src net.Destination
	if inbound != nil {
		src = inbound.Source
	} else {
		src = net.TCPDestination(net.AnyIP, 0)
	}

	data := struct {
		Source net.Destination
		Target net.Destination
	}{
		Source: src,
		Target: ob.Target,
	}

	filled := make([]*Header, len(header))
	for i, h := range header {
		tmpl, err := template.New(h.Key).Parse(h.Value)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer

		if err = tmpl.Execute(&buf, data); err != nil {
			return nil, err
		}
		filled[i] = &Header{Key: h.Key, Value: buf.String()}
	}

	return filled, nil
}

// setUpHTTPTunnel will create a socket tunnel via HTTP CONNECT method
func (c *Client) setUpHTTPTunnel(ctx context.Context, dest net.Destination, target string, user *protocol.MemoryUser, header []*Header, firstPayload []byte) (net.Conn, error) {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Header: make(http.Header),
		Host:   target,
	}

	if user != nil && user.Account != nil {
		account := user.Account.(*Account)
		auth := account.GetUsername() + ":" + account.GetPassword()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}

	for _, h := range header {
		req.Header.Set(h.Key, h.Value)
	}
	browser := http2.Chromium
	if config := tls.ConfigFromStreamSettings(c.parent.StreamSettings); config != nil {
		var userAgent string
		browser, userAgent = tls.GetBrowser(config.Fingerprint)
		if len(req.Header.Values("User-Agent")) == 0 {
			req.Header.Set("User-Agent", userAgent)
		}
	}
	utils.TryDefaultHeadersWith(req.Header, "nav")

	connectHTTP1 := func(rawConn net.Conn) (net.Conn, error) {
		defer context.AfterFunc(ctx, func() { _ = rawConn.Close() })()
		req.Header.Set("Proxy-Connection", "Keep-Alive")

		err := req.Write(rawConn)
		if err != nil {
			rawConn.Close()
			return nil, err
		}

		reader := bufio.NewReader(rawConn)
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			rawConn.Close()
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			rawConn.Close()
			return nil, errors.New("Proxy responded with non 200 code: " + resp.Status)
		}
		// Tunneled bytes (e.g. a server-first greeting) may arrive in the same read as the 200 response.
		if n := reader.Buffered(); n > 0 {
			early, _ := reader.Peek(n)
			return &earlyDataConn{Conn: rawConn, early: early}, nil
		}
		return rawConn, nil
	}

	// connectHTTP2 opens a tunnel on h2clientConn. The tunnel calls release once
	// it closes; on an error the caller releases.
	connectHTTP2 := func(rawConn net.Conn, h2clientConn *http2.ClientConn, release func()) (net.Conn, error) {
		pr, pw := io.Pipe()
		req.Body = pr

		var pErr error
		var wg sync.WaitGroup
		wg.Add(1)

		go func() {
			_, pErr = pw.Write(firstPayload)
			wg.Done()
		}()

		resp, err := h2clientConn.RoundTrip(req.WithContext(ctx))
		if err != nil {
			// The body writer may still copy firstPayload, which the caller
			// reuses. Closing the pipe ends every other wait of the write.
			_ = pr.CloseWithError(err)
			wg.Wait()
			return nil, err
		}

		// rawConn may carry other tunnels: a failure ends this stream only.
		// The caller closes a connection it dialed for this request.
		fail := func(err error) (net.Conn, error) {
			_ = pr.CloseWithError(err)
			wg.Wait()
			_ = resp.Body.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return fail(errors.New("Proxy responded with non 200 code: " + resp.Status))
		}
		// The stream ends with ctx, but not while its body writer waits for a
		// window, and a proxy may answer without ever taking the payload.
		stop := context.AfterFunc(ctx, func() { _ = pr.CloseWithError(ctx.Err()) })
		wg.Wait()
		stop()
		if pErr != nil {
			return fail(pErr)
		}
		return newHTTP2Conn(rawConn, pw, resp.Body, release), nil
	}

	if cached := c.acquireCached(); cached != nil {
		release := func() { c.releaseTunnel(cached) }
		proxyConn, err := connectHTTP2(cached.rawConn, cached.h2Conn, release)
		if err != nil {
			release()
			return nil, err
		}
		return proxyConn, nil
	}

	rawConn, err := c.parent.Transport.Dial(ctx, dest)
	if err != nil {
		return nil, err
	}
	rawConn = c.parent.WrapStatConn(rawConn)

	iConn := stat.TryUnwrapStatsConn(rawConn)

	nextProto := ""
	if tlsConn, ok := iConn.(*tls.Conn); ok {
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	} else if tlsConn, ok := iConn.(*tls.UConn); ok {
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	}

	switch nextProto {
	case "", "http/1.1":
		return connectHTTP1(rawConn)
	case "h2":
		// No IdleConnTimeout: the client closes an idle connection itself
		// (http2IdleConnTimeout).
		t := http2.Transport{Browser: browser, DisableCompression: true}
		h2clientConn, err := t.NewClientConn(rawConn)
		if err != nil {
			rawConn.Close()
			return nil, err
		}
		// The first CONNECT follows ctx, which the outbound handler cancels
		// before it closes the client; its tunnel counts from the start.
		owned := &h2Conn{
			rawConn: rawConn,
			h2Conn:  h2clientConn,
			tunnels: 1,
		}
		proxyConn, err := connectHTTP2(rawConn, h2clientConn, func() { c.releaseTunnel(owned) })
		if err != nil {
			rawConn.Close()
			return nil, err
		}
		if !c.own(owned) {
			// Close ran during the dial.
			_ = proxyConn.Close()
			_ = h2clientConn.Close()
			return nil, context.Canceled
		}
		return proxyConn, nil
	default:
		rawConn.Close()
		return nil, errors.New("negotiated unsupported application layer protocol: " + nextProto)
	}
}

func newHTTP2Conn(c net.Conn, pipedReqBody *io.PipeWriter, respBody io.ReadCloser, release func()) net.Conn {
	return &http2Conn{Conn: c, in: pipedReqBody, out: respBody, release: release}
}

type http2Conn struct {
	net.Conn
	in  *io.PipeWriter
	out io.ReadCloser
	// release ends the tunnel's count on its connection, once.
	release     func()
	releaseOnce sync.Once
}

func (h *http2Conn) Read(p []byte) (n int, err error) {
	return h.out.Read(p)
}

func (h *http2Conn) Write(p []byte) (n int, err error) {
	return h.in.Write(p)
}

func (h *http2Conn) CloseWrite() error {
	return h.in.Close()
}

func (h *http2Conn) Close() error {
	h.in.Close()
	err := h.out.Close()
	h.releaseOnce.Do(h.release)
	return err
}

// earlyDataConn returns the bytes read ahead together with the CONNECT response before reading from Conn.
type earlyDataConn struct {
	net.Conn
	early []byte
}

func (c *earlyDataConn) Read(p []byte) (int, error) {
	if len(c.early) > 0 {
		n := copy(p, c.early)
		c.early = c.early[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// CloseWrite half-closes the connection under the bytes read ahead, so the
// client's half-close after its request reaches the proxy here as well.
func (c *earlyDataConn) CloseWrite() error {
	return stat.TryCloseWrite(c.Conn)
}
