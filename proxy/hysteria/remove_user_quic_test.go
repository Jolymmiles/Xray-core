package hysteria

import (
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport/internet"
	hysteriatransport "github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type freedomTestDialer struct{}

func (freedomTestDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	return internet.DialSystem(ctx, dest, nil)
}

// newDirectFreedom returns a freedom outbound that dials the system directly,
// under the runtime and outbound handler contexts that core gives it.
func newDirectFreedom(t *testing.T, pm *policy.Instance) *freedom.Handler {
	t.Helper()
	instance := runtime.NewInstance(context.Background())
	instance.Policy = pm
	ctx := proxyman.ContextWithHandler(instance.Ctx, &proxyman.Handler{
		Ctx:            instance.Ctx,
		StreamSettings: &internet.MemoryStreamConfig{},
		Transport:      freedomTestDialer{},
	})
	fh, err := freedom.New(ctx, &freedom.Config{
		Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return fh
}

type freedomDirectDispatcher struct {
	freedom *freedom.Handler
}

func (*freedomDirectDispatcher) Start() error { return nil }
func (*freedomDirectDispatcher) Close() error { return nil }

func (*freedomDirectDispatcher) Dispatch(context.Context, net.Destination) (*buf.Link, error) {
	panic("not used")
}

func (d *freedomDirectDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *buf.Link) error {
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
		OriginalTarget: dest,
		Target:         dest,
	}})
	return d.freedom.Process(ctx, link)
}

// RemoveUser closes the removed user's authenticated QUIC connection
// (docs/FORK.md): Hysteria authenticates once per connection, so a removal
// that only cancels the user's context left the connection open, and every
// new TCP stream or UDP session on it was still served.
func TestRemoveUserClosesTheUsersQUICConnection(t *testing.T) {
	udpTarget, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpTarget.Close() })
	targetAddr := udpTarget.LocalAddr().String()

	validator := account.NewValidator(context.Background())
	acc, err := (&account.Account{Auth: "alice-secret"}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Add(&protocol.MemoryUser{
		Email:   "alice@example.com",
		Account: acc,
	}); err != nil {
		t.Fatal(err)
	}
	validator.Warmup()

	pm := &policy.Instance{}
	fh := newDirectFreedom(t, pm)
	disp := &freedomDirectDispatcher{freedom: fh}

	server := &Server{
		validator:     validator,
		policyManager: pm,
		sessionPolicy: policy.SessionDefault(),
	}

	certificate, certificateHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	serverSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "hysteria",
		ProtocolSettings: &hysteriatransport.Config{MasqType: "404", UdpIdleTimeout: 60},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{
			Certificate: []*tls.Certificate{tls.ParseCertificate(certificate)},
		},
		QuicParams: &internet.QuicParams{DisableChromeParrot: true},
	}
	clientSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "hysteria",
		ProtocolSettings: &hysteriatransport.Config{Auth: "alice-secret", MasqType: "404", UdpIdleTimeout: 60},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{
			PinnedPeerCertSha256: [][]byte{certificateHash[:]},
		},
		QuicParams: &internet.QuicParams{DisableChromeParrot: true},
	}

	port := reserveUDPPort(t)
	listenCtx := hysteriatransport.ContextWithValidator(context.Background(), validator)
	listener, err := hysteriatransport.Listen(listenCtx, net.LocalHostIP, port, serverSettings, func(_ context.Context, conn stat.Connection) {
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "hy-in"})
		_ = server.Process(ctx, net.Network_TCP, conn, disp)
		_ = conn.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	serverDest := net.TCPDestination(net.DomainAddress("localhost"), port)
	runCtx := context.Background()
	client, err := hysteriatransport.NewDialer(runCtx, clientSettings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.(io.Closer).Close() })

	// 1. Authenticate one QUIC connection before RemoveUser.
	// This stream stays open: the removal must end its QUIC connection.
	preStream, err := client.Dial(hysteriatransport.ContextWithDatagram(runCtx, false), serverDest)
	if err != nil {
		t.Fatal(err)
	}
	defer preStream.Close()

	// 2. Remove alice@example.com.
	if err := server.RemoveUser(context.Background(), "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	// The stream opened before the removal ends with its connection, not at
	// its read deadline.
	if err := preStream.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := preStream.Read(make([]byte, 1)); err == nil {
		t.Fatal("a stream of the removed user's connection read data after the removal")
	} else if netErr, ok := err.(stdnet.Error); ok && netErr.Timeout() {
		t.Fatal("the removed user's QUIC connection stayed open")
	}

	// 3. Open a new TCP stream on the already-authenticated QUIC connection.
	postTCP, err := client.Dial(hysteriatransport.ContextWithDatagram(runCtx, false), serverDest)
	if err == nil {
		defer postTCP.Close()
		_ = postTCP.SetDeadline(time.Now().Add(3 * time.Second))
		if err := WriteTCPRequest(postTCP, targetAddr); err == nil {
			ok, msg, respErr := ReadTCPResponse(postTCP)
			if respErr == nil && ok {
				t.Errorf("removed Hysteria user still opened a new TCP stream and received TCPResponseOK (msg=%q) on its existing QUIC connection", msg)
			}
		}
	}

	// 4. Open a new UDP session on the already-authenticated QUIC connection and
	// verify no datagram reaches udpTarget after RemoveUser.
	postUDP, err := client.Dial(hysteriatransport.ContextWithDatagram(runCtx, true), serverDest)
	if err == nil {
		defer postUDP.Close()
		payload := buf.New()
		payload.WriteString("after-remove-user")
		if err := (&UDPWriter{writer: postUDP, addr: targetAddr}).WriteMultiBuffer(buf.MultiBuffer{payload}); err == nil {
			_ = udpTarget.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			var got [64]byte
			if n, _, readErr := udpTarget.ReadFrom(got[:]); readErr == nil {
				t.Fatalf("removed Hysteria user still proxied UDP payload %q to target after RemoveUser", string(got[:n]))
			}
		}
	}
}
