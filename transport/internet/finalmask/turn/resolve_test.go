package turn

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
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
	ips     []net.IP
	options []dns.IPOption
	asked   []string
	values  []any
}

func (d *recordingDNS) LookupIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	d.asked = append(d.asked, domain)
	d.options = append(d.options, option)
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
	_, err := new(Config).resolvePeer(t.Context(), &dest, &internet.MaskDialer{DialUDP: func(context.Context, xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		return nil, nil, failure
	}})
	require.ErrorIs(t, err, failure)
}

// The peer of freedom is of the family that its client asked for, as without
// the mask.
func TestPeerBehindADialerProxyFollowsTheDomainStrategy(t *testing.T) {
	defer internet.InitSystemDialer(nil, nil)
	dest := xnet.UDPDestination(xnet.DomainAddress("localhost"), 443)
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{
		Name: "freedom", Target: dest, OriginalTarget: xnet.UDPDestination(xnet.LocalHostIPv6, 443),
	}})
	v4, v6 := dns.IPOption{IPv4Enable: true}, dns.IPOption{IPv6Enable: true}
	for strategy, want := range map[internet.DomainStrategy][]dns.IPOption{
		internet.DomainStrategy_AS_IS:     {{IPv4Enable: true, IPv6Enable: true}},
		internet.DomainStrategy_FORCE_IP:  {v6, v4},
		internet.DomainStrategy_FORCE_IP4: {v4},
	} {
		client := new(recordingDNS)
		internet.InitSystemDialer(client, new(udpProxy))
		fm := internet.NewFinalMask(nil, []internet.UDPMask{newConfig("127.0.0.1:3478")}, &internet.SocketConfig{DialerProxy: "proxy", DomainStrategy: strategy})
		_, err := fm.DialUDP(ctx, dest)
		require.ErrorIs(t, err, dns.ErrEmptyResponse)
		require.Equal(t, want, client.options, strategy)
	}
}

// A DNS server behind the outbound itself never answers. The open ends
// after a while and says what to do.
func TestPeerWhoseNameIsBehindTheOutboundIsAnError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dest := xnet.UDPDestination(xnet.DomainAddress("localhost"), 443)
		cfg := newConfig("127.0.0.1:3478")
		start := time.Now()
		_, err := cfg.WrapPacketConnClient(t.Context(), nil, &dest, &internet.MaskDialer{LookupIP: func(ctx context.Context, _ string) ([]net.IP, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorContains(t, err, "hosts")
		require.Equal(t, lookupTimeout, time.Since(start))
	})
}

func TestPeerWithoutADialerIsAnError(t *testing.T) {
	dest := xnet.UDPDestination(xnet.DomainAddress("localhost"), 443)
	for _, dialer := range []*internet.MaskDialer{nil, {}} {
		_, err := newConfig("127.0.0.1:3478").WrapPacketConnClient(t.Context(), nil, &dest, dialer)
		require.Error(t, err)
	}
}

// A closed outbound asks no DNS.
func TestClosedOutboundResolvesNothing(t *testing.T) {
	owner, end := context.WithCancel(t.Context())
	end()
	dest := xnet.UDPDestination(xnet.DomainAddress("localhost"), 443)
	_, err := newConfig("127.0.0.1:3478").WrapPacketConnClient(t.Context(), nil, &dest, &internet.MaskDialer{
		OwnerCtx: owner,
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			t.Error("asked")
			return nil, dns.ErrEmptyResponse
		},
	})
	require.ErrorIs(t, err, context.Canceled)
}

// The timeout is that of the TURN server, and can be short to try the next soon.
// A slow answer of the DNS is no reason to fail.
func TestSlowLookupOutlastsTheTimeoutOfTheServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newConfig("127.0.0.1:3478")
		cfg.Timeout = 500
		dest := xnet.UDPDestination(xnet.DomainAddress("localhost"), 443)
		peer, err := cfg.resolvePeer(t.Context(), &dest, &internet.MaskDialer{LookupIP: func(ctx context.Context, _ string) ([]net.IP, error) {
			select {
			case <-time.After(8 * time.Second):
				return []net.IP{{192, 0, 2, 1}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}})
		require.NoError(t, err)
		require.Equal(t, "192.0.2.1:443", peer.String())
	})
}

// addressPortStrategy can replace the port of a domain. Freedom still sends to
// the port that its client asked for, which means the conn's own peer.
func TestReplacedPortIsThatOfThePeer(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()
	plain := testDialer(mustAddr(t, server))
	dialer := &internet.MaskDialer{DialUDP: func(ctx context.Context, d xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		conn, addr, err := plain.DialUDP(ctx, d)
		if d.Address.Family().IsDomain() {
			addr = dest.RawNetAddr()
		}
		return conn, addr, err
	}}
	asked := xnet.UDPDestination(xnet.DomainAddress("srv.test"), 1)
	pc := dialOne(t, newConfig(server), dialer, &asked)
	defer pc.Close()
	require.NoError(t, pc.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := pc.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4zero, Port: 1})
	require.NoError(t, err)
	_, from, err := pc.ReadFrom(make([]byte, 64))
	require.NoError(t, err)
	require.Equal(t, dest.NetAddr(), from.String())
}
