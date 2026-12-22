package xdns

import (
	"context"
	gotls "crypto/tls"
	"crypto/x509"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// holdingRelay forwards a client's TCP connection to a server and, once held,
// stops passing the server's bytes back, as a path that loses the answers.
type holdingRelay struct {
	listener stdnet.Listener
	server   string
	held     atomic.Bool
	closed   chan struct{} // the client end was closed
}

func newHoldingRelay(t *testing.T, server string) *holdingRelay {
	t.Helper()
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &holdingRelay{listener: listener, server: server, closed: make(chan struct{})}
	t.Cleanup(func() { _ = listener.Close() })
	go r.serveOne(t)
	return r
}

func (r *holdingRelay) serveOne(t *testing.T) {
	client, err := r.listener.Accept()
	if err != nil {
		return
	}
	upstream, err := stdnet.Dial("tcp", r.server)
	if err != nil {
		_ = client.Close()
		return
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	go func() {
		p := make([]byte, 32<<10)
		for {
			n, err := upstream.Read(p)
			if n > 0 && !r.held.Load() {
				if _, err := client.Write(p[:n]); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	_, _ = io.Copy(upstream, client)
	close(r.closed)
}

// Closing a DoH resolver closes its h2 connection, also while a canceled
// query's stream is not gone yet: net/http keeps such a connection out of
// CloseIdleConnections until the server acknowledges the reset, and Close
// calls CloseIdleConnections once, so the connection stayed open after Close
// (#7717). The relay holds the server's bytes so that the acknowledgement
// cannot arrive before that call, whatever the scheduling.
func TestDOHResolverCloseClosesItsConnectionWithAStreamPending(t *testing.T) {
	ca, caHash := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign))
	issued, _ := cert.MustGenerate(ca, cert.DNSNames("dns.example"))
	certPEM, keyPEM := issued.ToPEM()
	caPEM, _ := ca.ToPEM()
	leaf, err := gotls.X509KeyPair(append(certPEM, caPEM...), keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	server.EnableHTTP2 = true
	server.TLS = &gotls.Config{Certificates: []gotls.Certificate{leaf}}
	server.StartTLS()
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })

	relay := newHoldingRelay(t, server.Listener.Addr().String())
	dialer := &internet.MaskDialer{DialTCP: func(context.Context, net.Destination) (net.Conn, error) {
		return stdnet.Dial("tcp", relay.listener.Addr().String())
	}}
	resolver, err := NewDOHResolver(context.Background(), &ResolverProto{
		Type: "https", Addr: "https://dns.example/dns-query", Worker: 1,
		TlsConfig: &tls.Config{PinnedPeerCertSha256: [][]byte{caHash[:]}},
	}, dialer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resolver.Close)

	queried := make(chan error, 1)
	go func() { queried <- resolver.(*DOHResolver).do([]byte("query")) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the query did not reach the server")
	}
	relay.held.Store(true)

	resolver.Close()
	select {
	case err := <-queried:
		if err == nil {
			t.Fatal("a query pending when the resolver closed succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pending query did not end when the resolver closed")
	}
	select {
	case <-relay.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the resolver's connection stayed open after Close")
	}
}
