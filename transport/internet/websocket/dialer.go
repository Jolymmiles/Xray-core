package websocket

import (
	"cmp"
	"context"
	gotls "crypto/tls"
	_ "embed"
	"encoding/base64"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/websocket"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http/httpguts"
)

// Dial dials a WebSocket connection to the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)
	var conn net.Conn
	if streamSettings.ProtocolSettings.(*Config).Ed > 0 {
		ctx, cancel := context.WithCancel(ctx)
		conn = &delayDialConn{
			dialed:         make(chan struct{}),
			cancel:         cancel,
			ctx:            ctx,
			dest:           dest,
			streamSettings: streamSettings,
		}
	} else {
		var err error
		if conn, err = dialWebSocket(ctx, dest, streamSettings, nil); err != nil {
			return nil, errors.New("failed to dial WebSocket").Base(err)
		}
	}
	return stat.Connection(conn), nil
}

func dialWebSocket(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, ed []byte) (net.Conn, error) {
	wsSettings := streamSettings.ProtocolSettings.(*Config)
	tConfig := tls.ConfigFromStreamSettings(streamSettings)
	host := wsSettings.Host
	if host == "" && tConfig != nil {
		host = tConfig.ServerName
	}
	if host == "" {
		host = dest.Address.String()
	}

	if browser_dialer.HasBrowserDialer() {
		// For Browser Dialer's optimized IP and non-standard port
		uri := "ws://"
		port := net.Port(80)
		if tConfig != nil {
			uri = "wss://"
			port = 443
		}
		uri += host
		if dest.Port != port {
			uri += ":" + dest.Port.String()
		}
		conn, err := browser_dialer.DialWS(uri+wsSettings.GetNormalizedPath(), ed)
		if err != nil {
			return nil, err
		}
		return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
	}

	host, err := httpguts.PunycodeHostPort(host)
	if err != nil {
		return nil, err
	}
	origin, userAgent, variant := "http://"+host, "chrome", "ws"
	var tlsConfig *gotls.Config
	if tConfig != nil {
		origin, variant = "https://"+host, "wss"
		_, userAgent = tls.GetBrowser(tConfig.Fingerprint)
		tlsConfig = tConfig.GetClientTLSConfig(tls.WithDestination(dest), tls.WithNextProto("http/1.1")) // may take a DNS query for ECH
	}
	header := wsSettings.GetRequestHeader(userAgent, variant)
	header.Set("Host", host)
	if len(header.Values("Origin")) == 0 {
		header.Set("Origin", origin)
	}
	if len(header.Values("User-Agent")) == 0 {
		header.Set("User-Agent", "Go-http-client/1.1")
	}
	if ed != nil {
		// RawURLEncoding is support by both V2Ray/V2Fly and XRay.
		header.Set("Sec-WebSocket-Protocol", base64.RawURLEncoding.EncodeToString(ed))
	}

	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := streamSettings.FinalMask.DialTCP(ctx, dest)
	if err != nil {
		return nil, errors.New("failed to dial to dest").Base(err)
	}
	if tConfig != nil {
		if fingerprint := tls.GetFingerprint(tConfig.Fingerprint); fingerprint != nil {
			uConn, err := tls.ClientHandshake(ctx, conn, tlsConfig, fingerprint, tls.WithHTTP11ALPN())
			if err != nil {
				return nil, err
			}
			conn = uConn
		} else {
			conn = tls.Client(conn, tlsConfig)
		}
	}
	wsConn, err := websocket.Client(ctx, conn, wsSettings.GetNormalizedPath(), header)
	if err != nil {
		conn.Close()
		return nil, cmp.Or(ctx.Err(), err)
	}
	return NewConnection(wsConn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
}

// delayDialConn dials on its first Write, so that the first payload can ride
// in the handshake as early data. A proxy reads it from one goroutine, writes
// it from another and closes it from whichever finishes first, so publishing
// the dialed connection is ordered against Close; after that, reads and
// writes keep the connection's one-reader, one-writer limit.
type delayDialConn struct {
	cancel         context.CancelFunc
	ctx            context.Context
	dest           net.Destination
	streamSettings *internet.MemoryStreamConfig

	dialMu sync.Mutex    // held by the Write that dials
	dialed chan struct{} // closed once the dialed connection is published

	mu     sync.Mutex // orders publishing the connection against Close
	conn   atomic.Pointer[dialedConn]
	closed atomic.Bool
}

type dialedConn struct {
	net.Conn
}

var errDeadlineBeforeDial = errors.New("WebSocket early data: deadline set before the first write dialed")

// LocalAddr returns nil until the deferred WebSocket dial has completed.
func (d *delayDialConn) LocalAddr() net.Addr {
	if conn := d.conn.Load(); conn != nil {
		return conn.LocalAddr()
	}
	return nil
}

// RemoteAddr returns nil until the deferred WebSocket dial has completed.
func (d *delayDialConn) RemoteAddr() net.Addr {
	if conn := d.conn.Load(); conn != nil {
		return conn.RemoteAddr()
	}
	return nil
}

func (d *delayDialConn) Write(b []byte) (int, error) {
	if d.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if conn := d.conn.Load(); conn != nil {
		return conn.Write(b)
	}
	d.dialMu.Lock()
	defer d.dialMu.Unlock()
	if conn := d.conn.Load(); conn != nil {
		return conn.Write(b)
	}
	if d.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	ed := b
	if len(ed) > int(d.streamSettings.ProtocolSettings.(*Config).Ed) {
		ed = nil
	}
	conn, err := dialWebSocket(d.ctx, d.dest, d.streamSettings, ed)
	if err != nil {
		d.Close()
		return 0, errors.New("failed to dial WebSocket").Base(err)
	}
	// A Close during the dial found nothing to close: this Write owns the
	// connection then.
	d.mu.Lock()
	if d.closed.Load() {
		d.mu.Unlock()
		conn.Close()
		return 0, io.ErrClosedPipe
	}
	d.conn.Store(&dialedConn{conn})
	d.mu.Unlock()
	close(d.dialed)
	if ed != nil {
		return len(ed), nil
	}
	return conn.Write(b)
}

func (d *delayDialConn) Read(b []byte) (int, error) {
	if d.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	conn := d.conn.Load()
	if conn == nil {
		select {
		case <-d.ctx.Done():
			return 0, io.ErrUnexpectedEOF
		case <-d.dialed:
		}
		conn = d.conn.Load()
	}
	return conn.Read(b)
}

func (d *delayDialConn) Close() error {
	d.mu.Lock()
	if d.closed.Load() {
		d.mu.Unlock()
		return nil
	}
	d.closed.Store(true)
	conn := d.conn.Load()
	d.mu.Unlock()
	d.cancel()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func (d *delayDialConn) SetDeadline(t time.Time) error {
	if conn := d.conn.Load(); conn != nil {
		return conn.SetDeadline(t)
	}
	return errDeadlineBeforeDial
}

func (d *delayDialConn) SetReadDeadline(t time.Time) error {
	if conn := d.conn.Load(); conn != nil {
		return conn.SetReadDeadline(t)
	}
	return errDeadlineBeforeDial
}

func (d *delayDialConn) SetWriteDeadline(t time.Time) error {
	if conn := d.conn.Load(); conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return errDeadlineBeforeDial
}
