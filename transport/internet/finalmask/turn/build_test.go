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
	"github.com/xtls/xray-core/common/log"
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
	first  sync.Once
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
	s.first.Do(func() { // a slow host sees the request again
		s.answer <- stun.MustBuild(stun.NewTransactionIDSetter(m.TransactionID),
			stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse), relayed).Raw
		close(s.answer)
	})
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
		return &closingSocket{scriptedSocket: newScriptedSocket(), answer: make(chan []byte, 1)}, serverAddr, ctx.Err()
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

// pooledAddress is an address whose owner uses it for another conn later.
type pooledAddress struct{ xnet.Address }

// The inbound of the conn that asked first uses the addresses of its metadata
// for another conn once that has left. The build, which goes on, has its own.
func TestBuildKeepsItsOwnMetadata(t *testing.T) {
	first, second := xnet.IPAddress([]byte{127, 0, 0, 2}), xnet.IPAddress([]byte{127, 0, 0, 3})
	pooled := &pooledAddress{first}
	at := func() xnet.Destination { return xnet.UDPDestination(pooled, 1000) }
	ctx := session.ContextWithInbound(t.Context(), &session.Inbound{Source: at(), Local: at(), Gateway: at()})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{nil, {OriginalTarget: at(), Target: at(), RouteTarget: at(), Gateway: pooled}})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	dialing, left := make(chan struct{}), make(chan struct{})
	seen := make(chan []xnet.Address, 1)
	dialer := &internet.MaskDialer{DialUDP: func(ctx context.Context, _ xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		close(dialing)
		<-left
		in, out := session.InboundFromContext(ctx), session.OutboundsFromContext(ctx)[1]
		seen <- []xnet.Address{
			in.Source.Address, in.Local.Address, in.Gateway.Address,
			out.OriginalTarget.Address, out.Target.Address, out.RouteTarget.Address, out.Gateway,
		}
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
	pooled.Address = second
	close(left)
	for i, address := range <-seen {
		require.Equal(t, first.String(), address.String(), i)
	}
}

// A dial of the TURN server that hangs, as a lookup of its name can, ends too,
// and the next server is asked.
func TestHangingDialEndsTheBuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		dialer := &internet.MaskDialer{DialUDP: func(ctx context.Context, _ xnet.Destination) (xnet.PacketConn, net.Addr, error) {
			if dials.Add(1) == 1 {
				<-ctx.Done()
				return nil, nil, ctx.Err()
			}
			return nil, nil, net.ErrClosed
		}}
		cfg := newConfig(serverAddr.String())
		cfg.Servers = append(cfg.Servers, cfg.Servers[0])
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		_, err := cfg.WrapPacketConnClient(ctx, nil, &peerDest, dialer)
		require.ErrorIs(t, err, net.ErrClosed)
		require.EqualValues(t, 2, dials.Load())
	})
}

// A dial that gives its socket only after its time is up leaves none open.
func TestLateDialIsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		late := newScriptedSocket()
		dialer := &internet.MaskDialer{DialUDP: func(ctx context.Context, _ xnet.Destination) (xnet.PacketConn, net.Addr, error) {
			<-ctx.Done()
			return late, serverAddr, nil
		}}
		_, err := newConfig(serverAddr.String()).WrapPacketConnClient(t.Context(), nil, &peerDest, dialer)
		require.ErrorIs(t, err, errTimeout)
		select {
		case <-late.done:
		default:
			t.Error("the socket is still open")
		}
	})
}

// A peer that no channel number is left for looks again after bindRetry, and
// not with each datagram.
func TestPeerWithoutAChannelNumberWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), serverAddr)
		defer a.stop()
		a.nextChan = channelMax + 1
		p := a.peerFor(peerAddr)
		a.bindAsync(p)
		a.nextChan = channelMax
		a.bindAsync(p)
		require.Empty(t, a.numbers)
		time.Sleep(bindRetry)
		a.bindAsync(p)
		require.Len(t, a.numbers, 1)
		time.Sleep(time.Minute) // the bind ends unanswered
	})
}

// boundPeer returns a conn whose peer has the channel ch.
func boundPeer(t *testing.T, a *allocation) (*conn, uint16) {
	c := a.newConn(peerAddr)
	p := c.peer
	ch, ok := a.takeChannel(p.key)
	require.True(t, ok)
	a.bindingEnded(p, ch, nil)
	p.permUntil = time.Now().Add(time.Hour)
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

		// Nor does a refusal of the next try unbind it.
		a.bindingEnded(c.peer, channelMin, &refusedError{net.ErrClosed})
		a.handleChannel(encodeChannel(channelMin, []byte("reply")))
		require.Len(t, c.q, 2)

		// And it is there for the peer that is evicted and comes back.
		require.NoError(t, c.Close())
		a.evict(c.peer)
		a.handleChannel(encodeChannel(channelMin, []byte("nobody's")))
		c = a.newConn(peerAddr)
		defer c.Close()
		a.handleChannel(encodeChannel(channelMin, []byte("reply")))
		require.Len(t, c.q, 1)
	})
}

// A refresh whose answer is lost may have bound the channel for longer, and its
// number stays with the peer for that.
func TestLostRefreshHoldsTheChannelNumber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), serverAddr)
		defer a.stop()
		a.nextChan = channelMax
		c, ch := boundPeer(t, a)
		time.Sleep(chanLifetime - chanRenew + time.Second)
		a.maintain(time.Now())
		require.NoError(t, c.Close())
		a.evict(c.peer)
		time.Sleep(15*time.Minute - time.Second)
		_, ok := a.takeChannel("other")
		require.False(t, ok)
		time.Sleep(time.Second)
		other, ok := a.takeChannel("other")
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

// The server sends the replies of a peer that is evicted and comes back on the
// channel that it still has bound.
func TestReturningPeerReadsItsOldChannel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), serverAddr)
		defer a.stop()
		c, ch := boundPeer(t, a)
		require.NoError(t, c.Close())
		a.evict(c.peer)
		other := a.newConn(&net.UDPAddr{IP: peerAddr.IP, Port: 8443})
		defer other.Close()
		c = a.newConn(peerAddr)
		defer c.Close()
		a.handleChannel(encodeChannel(ch, []byte("reply")))
		require.Len(t, c.q, 1)
		require.Empty(t, other.q)
	})
}

// laterStuckSocket takes writes until it is stuck.
type laterStuckSocket struct {
	*scriptedSocket
	stuck atomic.Bool
}

func (s *laterStuckSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	if s.stuck.Load() {
		<-s.done
		return 0, net.ErrClosed
	}
	return len(p), nil
}

// A link that gets stuck later ends the allocation, and with it the writes that
// neither a deadline nor a Close can end. The next conn builds another.
func TestStuckLinkEndsTheAllocation(t *testing.T) {
	for name, stuck := range map[string]func(*allocation, *conn){
		"data":    func(_ *allocation, c *conn) { _, _ = c.WriteTo([]byte("x"), nil) },
		"refresh": func(a *allocation, _ *conn) { _ = a.refresh() },
		"release": func(a *allocation, _ *conn) { a.deallocate() },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sock := &laterStuckSocket{scriptedSocket: newScriptedSocket()}
				a := testAllocation(sock, serverAddr)
				defer a.stop()
				c, _ := boundPeer(t, a)
				defer c.Close()
				go a.watch(t.Context())
				for range 100 { // one write a second that gets through
					_, err := c.WriteTo([]byte("x"), nil)
					require.NoError(t, err)
					time.Sleep(time.Second)
				}
				sock.stuck.Store(true)
				ended := make(chan struct{})
				go func() {
					stuck(a, c)
					close(ended)
				}()
				time.Sleep(stuckInterval - time.Second)
				require.False(t, a.closed.Load())
				time.Sleep(stuckInterval + 2*time.Second)
				require.True(t, a.closed.Load())
				<-ended
			})
		})
	}
}

// A slow link is not a stuck one.
func TestSlowLinkKeepsTheAllocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(slowSocket{newScriptedSocket()}, serverAddr)
		defer a.stop()
		c, _ := boundPeer(t, a)
		defer c.Close()
		go a.watch(t.Context())
		for range 20 {
			_, err := c.WriteTo([]byte("x"), nil)
			require.NoError(t, err)
		}
		require.False(t, a.closed.Load())
	})
}

type slowSocket struct{ *scriptedSocket }

func (s slowSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	time.Sleep(stuckInterval - time.Second)
	return len(p), nil
}

// A conn whose write fails late can find its peer evicted. It binds no channel
// for that, which nobody would give back.
func TestEvictedPeerBindsNoChannel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), serverAddr)
		defer a.stop()
		c := a.newConn(peerAddr)
		require.NoError(t, c.Close())
		a.evict(c.peer)
		a.bindAsync(c.peer)
		synctest.Wait()
		require.Empty(t, a.bindings)
	})
}

type logRecorder chan log.Message

func (r logRecorder) Handle(m log.Message) { r <- m }

// The logger reads a message later, when the buffer that the address of the
// datagram lies in may be another's.
func TestLogKeepsNoPooledAddress(t *testing.T) {
	recorder := make(logRecorder, 1)
	log.RegisterHandler(recorder)
	defer log.RegisterHandler(discardLog{})
	a := testAllocation(newScriptedSocket(), serverAddr)
	defer a.stop()
	c := a.newConn(peerAddr)
	defer c.Close()
	address := &net.UDPAddr{IP: net.ParseIP("2001:db8::17"), Port: 443}
	_, err := c.WriteTo([]byte("x"), address)
	require.NoError(t, err)
	clear(address.IP)
	require.Contains(t, (<-recorder).String(), "2001:db8::17")
}

type discardLog struct{}

func (discardLog) Handle(log.Message) {}

// writeSocket hands each write to write.
type writeSocket struct {
	*scriptedSocket
	write func([]byte) (int, error)
}

func (s *writeSocket) WriteTo(p []byte, _ net.Addr) (int, error) { return s.write(p) }

// While the link takes no write the maintenance tried a bind again each two
// seconds, where a peer's first bind waits bindRetry.
func TestFailedRebindWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var binds atomic.Int32
		a := testAllocation(&writeSocket{newScriptedSocket(), func([]byte) (int, error) {
			binds.Add(1)
			return 0, syscall.ENOBUFS
		}}, serverAddr)
		defer a.stop()
		c, _ := boundPeer(t, a)
		defer c.Close()
		start := time.Now()
		for time.Since(start) < chanLifetime {
			a.maintain(time.Now())
			time.Sleep(tickInterval)
		}
		require.EqualValues(t, chanRenew/bindRetry, binds.Load())
	})
}

// A server that leaves the permission requests of many peers unanswered does
// not keep the allocation from its refresh.
func TestLostPermissionsDoNotDelayTheRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), serverAddr)
		a.cfg.Timeout = 10000
		defer a.stop()
		for i := range maxPermBatch {
			c := a.newConn(&net.UDPAddr{IP: net.IPv4(198, 51, 100, byte(i+1)), Port: 443})
			defer c.Close()
		}
		due := time.Now().Add(40 * time.Second)
		a.nextRefresh.Store(due.UnixNano())
		a.maintain(time.Now())
		require.LessOrEqual(t, time.Since(due), a.timeout())
	})
}

// Writes that fail are no sign that a link takes data on which another waits.
func TestFailedWritesDoNotHideAStuckLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sock := newScriptedSocket()
		a := testAllocation(&writeSocket{sock, func(p []byte) (int, error) {
			if isChannelData(p) {
				return 0, syscall.ENOBUFS
			}
			<-sock.done
			return 0, net.ErrClosed
		}}, serverAddr)
		defer a.stop()
		go a.watch(t.Context())
		go a.deallocate()
		start := time.Now()
		for !a.closed.Load() && time.Since(start) < 5*stuckInterval {
			_ = a.writeChannel(channelMin, []byte("x"))
			time.Sleep(time.Second)
		}
		require.True(t, a.closed.Load())
	})
}
