package hysteria

import (
	"context"
	gotls "crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// protocolMemory is how long it is remembered what the site speaks. It may change while
// the listener stays.
const protocolMemory = time.Minute

// recently is a finding that holds for protocolMemory.
type recently struct {
	until atomic.Int64
}

func (r *recently) found()   { r.until.Store(time.Now().Add(protocolMemory).UnixNano()) }
func (r *recently) is() bool { return time.Now().UnixNano() < r.until.Load() }

// ErrHTTP2Only says that the site does not speak HTTP/1.1.
var ErrHTTP2Only = errors.New("the site speaks HTTP/2 only")

// HTTP1Dialer opens connections over TLS for HTTP/1.1.
type HTTP1Dialer struct {
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	Config    *gotls.Config
	noneNamed recently // the site names no protocol, whatever it is offered
	http2Only recently
}

// DialContext fails if the site has HTTP/2 only. A site in Go does not refuse who offers
// HTTP/1.1 alone, but names no protocol and hangs up on the request. So does one that
// knows nothing of protocols, but for the hanging up, so it is asked once more, with
// HTTP/2 on offer.
func (d *HTTP1Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.http2Only.is() {
		return nil, ErrHTTP2Only
	}
	conn, named, err := d.dial(ctx, network, addr, "http/1.1")
	if err != nil {
		if refusesHTTP1(err) {
			d.http2Only.found()
			err = ErrHTTP2Only
		}
		return nil, err
	}
	if named == "" && !d.noneNamed.is() {
		conn.Close() // first: it may take one connection at a time
		if conn, named, err = d.dial(ctx, network, addr, "h2", "http/1.1"); err != nil {
			return nil, err
		}
		if named == "h2" {
			conn.Close()
			d.http2Only.found()
			return nil, ErrHTTP2Only
		}
		d.noneNamed.found()
	}
	return conn, nil
}

func (d *HTTP1Dialer) dial(ctx context.Context, network, addr string, protocols ...string) (*gotls.Conn, string, error) {
	conn, err := d.Dial(ctx, network, addr)
	if err != nil {
		return nil, "", err
	}
	config := d.Config.Clone()
	config.NextProtos = protocols
	config.ServerName, _, _ = net.SplitHostPort(addr) // of the site, or of a proxy before it
	secure := gotls.Client(conn, config)
	if err := secure.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, "", err
	}
	return secure, secure.ConnectionState().NegotiatedProtocol, nil
}

// refusesHTTP1 reports whether a site over TLS has said that it does not speak HTTP/1.1.
func refusesHTTP1(err error) bool {
	op, ok := errors.AsType[*net.OpError](err)
	return ok && op.Op == "remote error" && op.Err != nil && op.Err.Error() == "tls: no application protocol" // whose type crypto/tls keeps to itself
}
