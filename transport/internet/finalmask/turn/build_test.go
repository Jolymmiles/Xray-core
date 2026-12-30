package turn

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

var (
	serverAddr = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 3478}
	peerAddr   = &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 443}
	peerDest   = xnet.UDPDestination(xnet.IPAddress(peerAddr.IP), xnet.Port(peerAddr.Port))
)

// closingSocket is closed right after the answer to the first Allocate.
type closingSocket struct {
	*scriptedSocket
	answer chan []byte
}

func (s *closingSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	m := &stun.Message{Raw: append([]byte(nil), p...)}
	if err := m.Decode(); err != nil {
		return 0, err
	}
	relayed := attrSetter(func(m *stun.Message) error {
		return (stun.XORMappedAddress{IP: serverAddr.IP, Port: 5000}).AddToAs(m, stun.AttrXORRelayedAddress)
	})
	s.answer <- stun.MustBuild(stun.NewTransactionIDSetter(m.TransactionID),
		stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse), relayed).Raw
	close(s.answer)
	return len(p), nil
}

func (s *closingSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	answer, ok := <-s.answer
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(p, answer), serverAddr, nil
}

// A path that drops each allocation as soon as it is there is an error, and not
// built anew without an end.
func TestAllocationsThatEndAtOnceAreNotBuiltForEver(t *testing.T) {
	var dials atomic.Int32
	dialer := &internet.MaskDialer{DialUDP: func(ctx context.Context, _ xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		dials.Add(1)
		return &closingSocket{newScriptedSocket(), make(chan []byte, 1)}, serverAddr, ctx.Err()
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for range 20 {
		pc, err := newConfig(serverAddr.String()).WrapPacketConnClient(ctx, nil, &peerDest, dialer)
		if err == nil { // it was as fast as the end of the allocation
			require.NoError(t, pc.Close())
		}
	}
	require.NoError(t, ctx.Err())
	require.LessOrEqual(t, dials.Load(), int32(20))
}

// Neither a canceled conn nor one of a closed outbound dials, or gets the
// allocation that is there.
func TestCanceledConnGetsAndBuildsNothing(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, open := range map[string]func(*Config, *internet.MaskDialer) (xnet.PacketConn, error){
		"conn": func(cfg *Config, dialer *internet.MaskDialer) (xnet.PacketConn, error) {
			return cfg.WrapPacketConnClient(canceled, nil, &peerDest, dialer)
		},
		"outbound": func(cfg *Config, dialer *internet.MaskDialer) (xnet.PacketConn, error) {
			return cfg.WrapPacketConnClient(t.Context(), nil, &peerDest, &internet.MaskDialer{OwnerCtx: canceled, DialUDP: dialer.DialUDP})
		},
	} {
		t.Run(name, func(t *testing.T) {
			var dials atomic.Int32
			plain := testDialer(mustAddr(t, server))
			dialer := &internet.MaskDialer{DialUDP: func(ctx context.Context, d xnet.Destination) (xnet.PacketConn, net.Addr, error) {
				dials.Add(1)
				return plain.DialUDP(ctx, d)
			}}
			cfg := newConfig(server)
			_, err := open(cfg, dialer)
			require.ErrorIs(t, err, context.Canceled)
			require.False(t, isKept(cfg))

			first := dialOne(t, cfg, dialer, &peerDest)
			defer first.Close()
			_, err = open(cfg, dialer)
			require.ErrorIs(t, err, context.Canceled)
			require.EqualValues(t, 1, first.(*conn).a.refs.Load())
			require.EqualValues(t, 1, dials.Load())
		})
	}
}

type stuckSocket struct{ *scriptedSocket }

func (s stuckSocket) WriteTo([]byte, net.Addr) (int, error) {
	<-s.done
	return 0, net.ErrClosed
}

// A link through another outbound that takes no more data holds a write
// without an end. The build still ends, and the next server is asked.
func TestStuckWriteEndsTheBuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		dialer := &internet.MaskDialer{DialUDP: func(context.Context, xnet.Destination) (xnet.PacketConn, net.Addr, error) {
			if dials.Add(1) == 1 {
				return stuckSocket{newScriptedSocket()}, serverAddr, nil
			}
			return nil, nil, net.ErrClosed
		}}
		cfg := newConfig(serverAddr.String())
		cfg.Servers = append(cfg.Servers, cfg.Servers[0])
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		start := time.Now()
		_, err := cfg.WrapPacketConnClient(ctx, nil, &peerDest, dialer)
		require.ErrorIs(t, err, net.ErrClosed)
		require.EqualValues(t, 2, dials.Load())
		require.Equal(t, cfg.dialTimeout()+allocateGrace, time.Since(start))
	})
}

// The inbound of the conn that asked first uses the addresses of its metadata
// for another conn once that has left. The build, which goes on, has its own.
func TestBuildKeepsItsOwnMetadata(t *testing.T) {
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	addresses := xnet.AcquireTCPConnectionAddresses(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 1000}, local)
	ctx := session.ContextWithInbound(t.Context(), &session.Inbound{Source: addresses.Source(), Local: addresses.Local()})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Gateway: addresses.Source().Address}})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	dialing, left := make(chan struct{}), make(chan struct{})
	gateways := make(chan string, 1)
	var once sync.Once
	dialer := &internet.MaskDialer{DialUDP: func(ctx context.Context, _ xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		once.Do(func() {
			close(dialing)
			<-left
			gateways <- session.OutboundsFromContext(ctx)[0].Gateway.String() + " " + session.InboundFromContext(ctx).Source.String()
		})
		return nil, nil, net.ErrClosed
	}}
	result := make(chan error, 1)
	go func() {
		_, err := newConfig(serverAddr.String()).WrapPacketConnClient(ctx, nil, &peerDest, dialer)
		result <- err
	}()
	<-dialing
	cancel()
	require.ErrorIs(t, <-result, context.Canceled)
	addresses.Release()
	next := xnet.AcquireTCPConnectionAddresses(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 1001}, local)
	defer next.Release()
	close(left)
	require.Equal(t, "127.0.0.2 tcp:127.0.0.2:1000", <-gateways)
}

// boundPeer returns a conn whose peer has the channel ch.
func boundPeer(t *testing.T, a *allocation) (*conn, uint16) {
	c := a.newConn(peerAddr)
	p := c.peer
	ch, ok := a.takeChannel(p.key)
	require.True(t, ok)
	now := time.Now()
	p.ch, p.chUntil, p.chHeld = ch, now.Add(chanLifetime), now.Add(chanLifetime+chanReuse)
	p.permUntil = now.Add(time.Hour)
	a.byChan[ch] = p
	return c, ch
}

// The server that binds a channel uses it at once, also if its answer is lost.
func TestChannelDataAfterALostBindAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), serverAddr)
		defer a.stop()
		c := a.newConn(peerAddr)
		a.bindAsync(c.peer)
		time.Sleep(10 * time.Second)
		require.Zero(t, c.peer.ch)
		a.handleChannel(encodeChannel(channelMin, []byte("reply")))
		require.Len(t, c.q, 1)

		// Nothing is left of the peer once it is evicted.
		require.NoError(t, c.Close())
		a.evict(c.peer)
		require.Empty(t, a.byChan)
	})
}

// A refresh whose answer is lost may have bound the channel for longer, and its
// number stays with the peer for that.
func TestLostRefreshHoldsTheChannelNumber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), serverAddr)
		defer a.stop()
		c, ch := boundPeer(t, a)
		time.Sleep(chanLifetime - chanRenew + time.Second)
		a.maintain(time.Now())
		require.NoError(t, c.Close())
		a.evict(c.peer)
		time.Sleep(15*time.Minute - time.Second)
		other, ok := a.takeChannel("other")
		require.True(t, ok)
		require.NotEqual(t, ch, other)
		time.Sleep(time.Second)
		other, ok = a.takeChannel("other")
		require.True(t, ok)
		require.Equal(t, ch, other)
	})
}

// channelErrorSocket fails once to write ChannelData.
type channelErrorSocket struct {
	*scriptedSocket
	failed   bool
	channels int
}

func (s *channelErrorSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	if isChannelData(p) {
		if !s.failed {
			s.failed = true
			return 0, syscall.ENOBUFS
		}
		s.channels++
	}
	return len(p), nil
}

// An error of the local socket does not unbind the channel at the server, which
// refuses the peer another.
func TestLocalWriteErrorKeepsTheChannel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sock := &channelErrorSocket{scriptedSocket: newScriptedSocket()}
		a := testAllocation(sock, serverAddr)
		defer a.stop()
		c, ch := boundPeer(t, a)
		defer c.Close()
		for range 2 {
			_, err := c.WriteTo([]byte("x"), nil)
			require.NoError(t, err)
		}
		require.Equal(t, ch, c.peer.ch)
		require.Equal(t, 1, sock.channels)
	})
}

// Behind a dialer that tells no address the conn has the unspecified one, and
// freedom sends the datagrams to the domain there: those to another port of it
// go to that port, not to that of the conn.
func TestUnspecifiedAddressIsThatOfThePeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), serverAddr)
		defer a.stop()
		c := a.newConn(peerAddr)
		defer c.Close()
		c.peer.permUntil = time.Now().Add(time.Hour)
		for _, to := range []*net.UDPAddr{{IP: net.IPv4zero}, {IP: net.IPv4zero, Port: peerAddr.Port}, {IP: net.IPv6unspecified, Port: peerAddr.Port}} {
			_, err := c.WriteTo([]byte("x"), to)
			require.NoError(t, err)
		}
		require.Len(t, a.snapshot(), 1)
		other := &net.UDPAddr{IP: peerAddr.IP, Port: 8443}
		a.peerFor(other).permUntil = time.Now().Add(time.Hour)
		_, err := c.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4zero, Port: other.Port})
		require.NoError(t, err)
		require.Equal(t, 1, a.peerFor(other).sent)
		require.Equal(t, 3, c.peer.sent)
	})
}
