package masque

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const (
	siteDialTimeout = 10 * time.Second
	// How long a visitor may go on sending after the answer that ended his
	// connection, as nginx has it. Closing at once could cost him the answer.
	lingerTimeout = 5 * time.Second
)

// siteDialer returns what connects to the site of a masquerade that can be handed
// the connections of HTTP/1.1 visitors as they are, or nil: when the requests
// have to be changed on their way, or the site is reached over TLS or a proxy.
func siteDialer(config *Masquerade) func(context.Context) (net.Conn, error) {
	if !strings.EqualFold(config.Type, "proxy") || config.UrlRewriteHost || config.UrlXForwarded {
		return nil
	}
	u, err := url.Parse(config.Url)
	if err != nil {
		return nil
	}
	network, address := "unix", u.Path
	switch u.Scheme {
	case "", "unix":
	case "http":
		if strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" {
			return nil
		}
		if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); proxy != nil || err != nil {
			return nil
		}
		port := u.Port()
		if port == "" {
			port = "80"
		}
		network, address = "tcp", net.JoinHostPort(u.Hostname(), port)
	default:
		return nil
	}
	dialer := &net.Dialer{Timeout: siteDialTimeout}
	return func(ctx context.Context) (net.Conn, error) { return dialer.DialContext(ctx, network, address) }
}

// handHTTP1 hands the connection of a visitor to the site, which says all there
// is to say on it, and returns when it is closed. It reports whether the site was
// there. No tunnel begins over HTTP/1.1, so nothing has to be looked at.
func (s *webSite) handHTTP1(ctx context.Context, conn net.Conn) bool {
	if s.dial == nil {
		return false
	}
	site, err := s.dial(ctx)
	if err != nil {
		if ctx.Err() == nil {
			errors.LogErrorInner(ctx, err, "MASQUE: the masqueraded site is not there")
		}
		return false
	}
	defer site.Close()
	defer conn.Close()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		io.Copy(site, conn)
		closeWrite(site)
	}()
	io.Copy(conn, site)
	conn.SetReadDeadline(time.Now().Add(lingerTimeout))
	closeWrite(conn)
	<-sent // the site reads on for a while, or has closed
	return true
}

// closeWrite says that nothing more comes, on every layer that can.
func closeWrite(conn net.Conn) {
	for {
		if c, ok := conn.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		c, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return
		}
		conn = c.NetConn()
	}
}

type siteConnectionKey struct{}

// connectionTransport notes, for a visitor over HTTP/1.1, what the site says
// about the connection. ReverseProxy takes it away, and Go's server says nothing
// of its own where nginx always does.
type connectionTransport struct {
	http.RoundTripper
}

func (t connectionTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rsp, err := t.RoundTripper.RoundTrip(r)
	if said, ok := r.Context().Value(siteConnectionKey{}).(*string); ok && err == nil {
		switch {
		case rsp.Close:
			*said = "close"
		case strings.EqualFold(rsp.Header.Get("Connection"), "keep-alive"),
			rsp.ProtoMajor >= 2 && strings.HasPrefix(rsp.Header.Get("Server"), "nginx"): // HTTP/2 has no such header
			*said = "keep-alive"
		}
	}
	return rsp, err
}

// nameConnection passes on what connectionTransport has noted.
func nameConnection(rsp *http.Response) {
	if said, ok := rsp.Request.Context().Value(siteConnectionKey{}).(*string); ok && *said != "" && rsp.StatusCode != http.StatusSwitchingProtocols {
		rsp.Header.Set("Connection", *said)
	}
}
