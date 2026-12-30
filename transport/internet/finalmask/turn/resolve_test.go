package turn

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

// udpProxy is an outbound that sends each link to its target.
type udpProxy struct {
	outbound.Manager
	outbound.Handler
	mu      sync.Mutex
	targets []string
}

func (p *udpProxy) GetHandler(string) outbound.Handler { return p }

func (p *udpProxy) Dispatch(ctx context.Context, link *buf.Link) {
	outbounds := session.OutboundsFromContext(ctx)
	target := outbounds[len(outbounds)-1].Target
	p.mu.Lock()
	p.targets = append(p.targets, target.NetAddr())
	p.mu.Unlock()
	defer common.Close(link.Writer)
	defer common.Interrupt(link.Reader)
	conn, err := net.Dial("udp", target.NetAddr())
	if err != nil {
		return
	}
	go func() {
		for {
			b := buf.New()
			if _, err := b.ReadFrom(conn); err != nil {
				b.Release()
				return
			}
			if link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}) != nil {
				return
			}
		}
	}()
	defer conn.Close()
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		for _, b := range mb {
			_, _ = conn.Write(b.Bytes())
		}
		buf.ReleaseMulti(mb)
		if err != nil {
			return
		}
	}
}

type contextKey struct{}

type recordingDNS struct {
	ips    []net.IP
	asked  []string
	values []any
}

func (d *recordingDNS) LookupIP(ctx context.Context, domain string, _ dns.IPOption) ([]net.IP, uint32, error) {
	d.asked = append(d.asked, domain)
	d.values = append(d.values, ctx.Value(contextKey{}))
	if len(d.ips) == 0 {
		return nil, 0, dns.ErrEmptyResponse
	}
	return d.ips, 60, nil
}

// Through another outbound (dialerProxy) the dialer cannot tell the address of
// a domain, which the TURN server needs. The DNS of the config tells it, not
// that of the system, which the user of a proxy may not want to know the name;
// and nothing is dialed to the peer itself.
func TestPeerBehindADialerProxyIsResolvedByTheConfiguredDNS(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()
	dest.Address = xnet.DomainAddress("localhost") // the system knows it
	defer internet.InitSystemDialer(nil, nil)

	for _, ips := range [][]net.IP{{net.ParseIP("2001:db8::1"), net.IPv4(127, 0, 0, 1)}, nil} {
		proxy, client := new(udpProxy), &recordingDNS{ips: ips}
		internet.InitSystemDialer(client, proxy)
		fm := internet.NewFinalMask(nil, []internet.UDPMask{newConfig(server)}, &internet.SocketConfig{DialerProxy: "proxy"})
		conn, err := fm.DialUDP(context.WithValue(t.Context(), contextKey{}, "ctx"), dest)
		require.Equal(t, []string{"localhost"}, client.asked)
		require.Equal(t, []any{"ctx"}, client.values)
		if ips == nil {
			require.ErrorIs(t, err, dns.ErrEmptyResponse)
			require.Empty(t, proxy.targets)
			continue
		}
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = conn.Write([]byte("by proxy"))
		require.NoError(t, err)
		answer := make([]byte, 64)
		n, err := conn.Read(answer)
		require.NoError(t, err)
		require.Equal(t, "by proxy", string(answer[:n]))
		proxy.mu.Lock()
		require.Equal(t, []string{server}, proxy.targets)
		proxy.mu.Unlock()
	}
}

// A dialer that fails to resolve the peer is not passed over for the system's DNS.
func TestPeerThatTheDialerCannotResolveIsAnError(t *testing.T) {
	dest := xnet.UDPDestination(xnet.DomainAddress("localhost"), 443)
	failure := context.DeadlineExceeded
	_, err := resolvePeer(t.Context(), &dest, &internet.MaskDialer{DialUDP: func(context.Context, xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		return nil, nil, failure
	}})
	require.ErrorIs(t, err, failure)
}
