package xdrive

import (
	"context"
	gotls "crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
	"github.com/xtls/xray-core/transport/internet/tls/refreshtest"
)

// The client builds a TLS config for each connection, with the host as SNI,
// and none of them starts a certificate refresh worker, over TCP or h3.
func TestServiceClientDialsStartNoCertificateRefreshWorkers(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		config, baseline := refreshtest.Config(t, tls.Certificate_ENCIPHERMENT)
		server := newTLSServer(t, &gotls.Config{NextProtos: chromeALPN}, func(w http.ResponseWriter, r *http.Request) {})
		// every host gets a connection of its own, all to the server
		settings := server.settings(config)
		dest := xnet.DestinationFromAddr(server.Listener.Addr())
		settings.Destination = &dest
		client := newServiceClient(context.Background(), new(sync.Map), settings, 5*time.Second, 8)
		for _, host := range []string{"a.example", "b.example", "c.example"} {
			resp, err := client.Get("https://" + host + "/")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		}
		if conns := server.conns.Load(); conns != 3 {
			t.Fatalf("the client opened %d connections, want 3", conns)
		}
		if workers := refreshtest.Workers() - baseline; workers != 0 {
			t.Fatalf("three connections started %d certificate refresh workers", workers)
		}
	})
	t.Run("h3", func(t *testing.T) {
		config, baseline := refreshtest.Config(t, tls.Certificate_ENCIPHERMENT)
		server := newH3Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		client := newServiceClient(context.Background(), new(sync.Map), server.settings(config), 5*time.Second, 8)
		for _, url := range []string{"https://www.googleapis.com/drive/v3/files", "https://oauth2.googleapis.com/token"} {
			resp, err := client.Get(url)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		}
		if conns := server.conns.Load(); conns != 2 {
			t.Fatalf("the client opened %d connections, want 2", conns)
		}
		if workers := refreshtest.Workers() - baseline; workers != 0 {
			t.Fatalf("two connections started %d certificate refresh workers", workers)
		}
	})
}

// The servers these tests dial, kept from the client tests that upstream
// removed with its rewrite of the client (c932fd8f).

type tlsServer struct {
	*httptest.Server
	mu     sync.Mutex
	hello  *gotls.ClientHelloInfo
	conns  atomic.Int32
	closed atomic.Int32
}

func newTLSServer(t *testing.T, config *gotls.Config, handler http.HandlerFunc) *tlsServer {
	t.Helper()

	s := &tlsServer{Server: httptest.NewUnstartedServer(handler)}
	config.GetConfigForClient = func(hello *gotls.ClientHelloInfo) (*gotls.Config, error) {
		s.mu.Lock()
		s.hello = hello
		s.mu.Unlock()
		return nil, nil
	}
	s.TLS = config
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			s.conns.Add(1)
		case http.StateClosed:
			s.closed.Add(1)
		}
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *tlsServer) lastHello() *gotls.ClientHelloInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hello
}

// settings pins the certificate of the server in config
func (s *tlsServer) settings(config *tls.Config) *internet.MemoryStreamConfig {
	config.PinnedPeerCertSha256 = [][]byte{tls.GenerateCertHash(s.Certificate())}
	return &internet.MemoryStreamConfig{ProtocolName: protocolName, SecuritySettings: config}
}

// picked is the protocol a server with ALPN protos answers a Chrome hello with
var chromeALPN = []string{"h2", "http/1.1"}

// the hello offers the ALPN of the fingerprint whatever "alpn" says, or with Go
// TLS that of the config, h2 and http/1.1 by default, and the client speaks what
// the server picks from it
type h3Server struct {
	port         xnet.Port
	hash, caHash [32]byte
	mu           sync.Mutex
	snis         []string
	conns        atomic.Int32
	closed       atomic.Int32
}

func newH3Server(t *testing.T, handler http.Handler) *h3Server {
	t.Helper()

	// ECDSA, as ChromeParrot offers no Ed25519, from a CA of its own
	ca, caHash := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	certificate, hash := cert.MustGenerate(ca, cert.DNSNames("www.googleapis.com", "oauth2.googleapis.com"))
	key, err := x509.ParsePKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &h3Server{port: xnet.Port(conn.LocalAddr().(*net.UDPAddr).Port), hash: hash, caHash: caHash}
	server := &http3.Server{
		Handler: handler,
		TLSConfig: http3.ConfigureTLSConfig(&gotls.Config{
			Certificates: []gotls.Certificate{{Certificate: [][]byte{certificate.Certificate, ca.Certificate}, PrivateKey: key}},
			GetConfigForClient: func(hello *gotls.ClientHelloInfo) (*gotls.Config, error) {
				s.mu.Lock()
				s.snis = append(s.snis, hello.ServerName)
				s.mu.Unlock()
				return nil, nil
			},
		}),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			s.conns.Add(1)
			context.AfterFunc(c.Context(), func() { s.closed.Add(1) })
			return ctx
		},
	}
	go server.Serve(conn)
	t.Cleanup(func() {
		server.Close()
		conn.Close()
	})
	return s
}

// settings sends every host to the server over h3, through a destination built
// as TCP the way conf builds it, and pins the certificate of the server in config
func (s *h3Server) settings(config *tls.Config) *internet.MemoryStreamConfig {
	config.NextProtocol = []string{"h3"}
	config.PinnedPeerCertSha256 = [][]byte{s.hash[:]}
	return &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		Destination:      &xnet.Destination{Address: xnet.LocalHostIP, Port: s.port, Network: xnet.Network_TCP},
		SecuritySettings: config,
	}
}

func (s *h3Server) seenSNIs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(slices.Values(s.snis))
}

// one client serves two hosts, and each gets its own SNI unless serverName
// says otherwise, which is also the name a pinned CA checks the certificate for
