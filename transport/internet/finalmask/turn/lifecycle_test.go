package turn

import (
	"context"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// grantingSocket is a link to a TURN server that grants every request. hook
// sees each write first, with method 0 for ChannelData, and may take it over.
type grantingSocket struct {
	*scriptedSocket
	hook func(s *grantingSocket, method stun.Method) (taken bool, err error)
}

func (s *grantingSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	var m stun.Message
	if stun.IsMessage(p) {
		m.Raw = append([]byte(nil), p...)
		if err := m.Decode(); err != nil {
			return 0, err
		}
	}
	if taken, err := s.hook(s, m.Type.Method); err != nil {
		return 0, err
	} else if taken || m.Type.Class != stun.ClassRequest || m.Type.Method == 0 {
		return len(p), nil
	}
	attrs := []stun.Setter{stun.NewTransactionIDSetter(m.TransactionID), stun.NewType(m.Type.Method, stun.ClassSuccessResponse), lifetimeAttr(uint32(minLifetime / time.Second))}
	if m.Type.Method == stun.MethodAllocate {
		attrs = append(attrs, attrSetter(func(m *stun.Message) error {
			return (stun.XORMappedAddress{IP: serverAddr.IP, Port: 5000}).AddToAs(m, stun.AttrXORRelayedAddress)
		}))
	}
	go func() {
		select {
		case s.in <- packetFrom{stun.MustBuild(attrs...).Raw, serverAddr}:
		case <-s.done:
		}
	}()
	return len(p), nil
}

func grantingDialer(t *testing.T, hook func(*grantingSocket, stun.Method) (bool, error)) *internet.MaskDialer {
	return &internet.MaskDialer{OwnerCtx: t.Context(), DialUDP: func(context.Context, xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		return &grantingSocket{newScriptedSocket(), hook}, serverAddr, nil
	}}
}

// A link that gets stuck later ends the allocation, and with it the writes that
// neither a deadline nor a Close can end. The next conn builds another.
func TestStuckLinkEndsTheAllocation(t *testing.T) {
	for name, write := range map[string]func(*conn){
		"data":    func(c *conn) { _, _ = c.WriteTo([]byte("x"), nil) },
		"refresh": func(c *conn) { _ = c.a.refresh() },
		"release": func(c *conn) { c.a.deallocate() },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var stuck atomic.Pointer[grantingSocket]
				var last atomic.Pointer[grantingSocket]
				dialer := grantingDialer(t, func(s *grantingSocket, _ stun.Method) (bool, error) {
					last.Store(s)
					if s == stuck.Load() {
						<-s.done
						return true, net.ErrClosed
					}
					return false, nil
				})
				cfg := newConfig(serverAddr.String())
				c := dialOne(t, cfg, dialer, &peerDest).(*conn)
				defer c.Close()
				for range 100 { // one write a second that gets through
					_, err := c.WriteTo([]byte("x"), nil)
					require.NoError(t, err)
					time.Sleep(time.Second)
				}
				stuck.Store(last.Load())
				ended := make(chan struct{})
				go func() {
					write(c)
					close(ended)
				}()
				time.Sleep(stuckInterval - time.Second)
				require.False(t, c.a.closed.Load())
				time.Sleep(stuckInterval + 2*time.Second)
				require.True(t, c.a.closed.Load())
				<-ended

				next := dialOne(t, cfg, dialer, &peerDest).(*conn)
				defer next.a.stop()
				defer next.Close()
				require.NotSame(t, c.a, next.a)
				_, err := next.WriteTo([]byte("x"), nil)
				require.NoError(t, err)
			})
		})
	}
}

// A slow link is not a stuck one.
func TestSlowLinkKeepsTheAllocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := dialOne(t, newConfig(serverAddr.String()), grantingDialer(t, func(_ *grantingSocket, method stun.Method) (bool, error) {
			if method == 0 || method == stun.MethodSend {
				time.Sleep(stuckInterval - time.Second)
			}
			return false, nil
		}), &peerDest).(*conn)
		defer c.a.stop()
		defer c.Close()
		for range 20 {
			_, err := c.WriteTo([]byte("x"), nil)
			require.NoError(t, err)
		}
		require.False(t, c.a.closed.Load())
	})
}

// Writes that fail are no sign that a link takes data on which another waits.
func TestFailedWritesDoNotHideAStuckLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := dialOne(t, newConfig(serverAddr.String()), grantingDialer(t, func(s *grantingSocket, method stun.Method) (bool, error) {
			switch method {
			case 0, stun.MethodSend:
				return true, syscall.ENOBUFS
			case stun.MethodRefresh:
				<-s.done
				return true, net.ErrClosed
			}
			return false, nil
		}), &peerDest).(*conn)
		defer c.a.stop()
		defer c.Close()
		go c.a.deallocate()
		for start := time.Now(); !c.a.closed.Load() && time.Since(start) < 5*stuckInterval; time.Sleep(time.Second) {
			_, err := c.WriteTo([]byte("x"), nil)
			require.Error(t, err)
		}
		require.True(t, c.a.closed.Load())
	})
}

// A write that waits when watch looks, and fails, is not the next one, which
// waits when watch looks again.
func TestWritesApartAreNotOneStuckWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sends := 0
		c := dialOne(t, newConfig(serverAddr.String()), grantingDialer(t, func(_ *grantingSocket, method stun.Method) (bool, error) {
			if method != stun.MethodSend {
				return false, nil
			}
			time.Sleep(2 * time.Second)
			if sends++; sends == 1 {
				return true, syscall.ENOBUFS
			}
			return true, nil
		}), &peerDest).(*conn)
		defer c.a.stop()
		defer c.Close()
		c.a.nextRefresh.Store(time.Now().Add(time.Hour).UnixNano()) // whose write would get through in between
		time.Sleep(stuckInterval - time.Second)
		_, err := c.WriteTo([]byte("x"), nil)
		require.ErrorIs(t, err, syscall.ENOBUFS)
		time.Sleep(stuckInterval - 2*time.Second)
		_, err = c.WriteTo([]byte("x"), nil)
		require.NoError(t, err)
		require.False(t, c.a.closed.Load())
	})
}

// A server that leaves the requests for its peers unanswered does not keep the
// allocation from its refresh, for which a third of the lifetime is left.
func TestLostAnswersDoNotDelayTheRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var refreshed atomic.Int64
		dialer := grantingDialer(t, func(_ *grantingSocket, method stun.Method) (bool, error) {
			if method == stun.MethodRefresh {
				refreshed.CompareAndSwap(0, time.Now().UnixNano())
			}
			return method == stun.MethodCreatePermission || method == stun.MethodChannelBind, nil
		})
		cfg := newConfig(serverAddr.String())
		cfg.Timeout = int64(maxTimeout / time.Millisecond)
		start := time.Now()
		for i := range maxPermBatch {
			c := dialOne(t, cfg, dialer, &xnet.Destination{Network: xnet.Network_UDP, Address: xnet.IPAddress([]byte{198, 51, 100, byte(i + 1)}), Port: 443}).(*conn)
			if i == 0 {
				defer c.a.stop()
			}
			defer c.Close()
		}
		time.Sleep(minLifetime)
		require.NotZero(t, refreshed.Load(), "the allocation has expired")
		require.LessOrEqual(t, time.Unix(0, refreshed.Load()).Sub(start), minLifetime*2/3+tickInterval)
	})
}

// Permissions whose answers are lost take longer to ask for than the channels
// have left when it is time to renew them.
func TestLostAnswersDoNotDelayTheChannel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var lost atomic.Bool
		var binds atomic.Int32
		dialer := grantingDialer(t, func(_ *grantingSocket, method stun.Method) (bool, error) {
			if method == stun.MethodChannelBind {
				binds.Add(1)
			}
			return lost.Load() && method == stun.MethodCreatePermission, nil
		})
		cfg := newConfig(serverAddr.String())
		cfg.Timeout = int64(maxTimeout / time.Millisecond)
		var conns []*conn
		for i := range maxPermBatch {
			c := dialOne(t, cfg, dialer, &xnet.Destination{Network: xnet.Network_UDP, Address: xnet.IPAddress([]byte{198, 51, 100, byte(i + 1)}), Port: 443}).(*conn)
			defer c.Close()
			require.NoError(t, c.a.ensurePermission(c.peer, nil, nil))
			conns = append(conns, c)
		}
		a := conns[0].a
		defer a.stop()
		// The channel is a few seconds younger than the permissions.
		time.Sleep(3 * tickInterval)
		a.bindAsync(conns[0].peer)
		synctest.Wait()
		require.EqualValues(t, 1, binds.Load())
		lost.Store(true)
		time.Sleep(chanLifetime - time.Second)
		require.EqualValues(t, 2, binds.Load(), "the channel was not renewed in its time")
	})
}

// A peer whose last conn leaves while its channel is being renewed stays until
// the server has answered.
func TestPeerStaysWhileItsChannelIsRenewed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var binds atomic.Int32
		a := testAllocation(&grantingSocket{newScriptedSocket(), func(_ *grantingSocket, method stun.Method) (bool, error) {
			if method == stun.MethodChannelBind {
				binds.Add(1)
			}
			return method == stun.MethodChannelBind, nil // no answer
		}}, serverAddr)
		a.cfg.Idle = 1
		a.cfg.Timeout = int64(maxTimeout / time.Millisecond)
		defer a.stop()
		go a.readLoop()
		c, _ := boundPeer(t, a)
		time.Sleep(chanLifetime - chanRenew + time.Second)
		go a.renewChannel(time.Now())
		synctest.Wait()
		require.NotZero(t, binds.Load())
		require.NoError(t, c.Close())
		time.Sleep(2 * time.Second)
		a.maintain(time.Now())
		require.Contains(t, a.snapshot(), c.peer)
		time.Sleep(maxTimeout)
		a.maintain(time.Now())
		require.NotContains(t, a.snapshot(), c.peer)
	})
}

// waitForBlocked waits until a goroutine waits for a mutex in fn.
func waitForBlocked(t *testing.T, fn string) {
	t.Helper()
	stacks := make([]byte, 1<<20)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); runtime.Gosched() {
		for g := range strings.SplitSeq(string(stacks[:runtime.Stack(stacks, true)]), "\n\n") {
			if strings.Contains(g, fn+"(") && strings.Contains(g, "Mutex).lockSlow") {
				return
			}
		}
	}
	t.Fatal("no goroutine waits for a mutex in ", fn)
}

// A writer that waits for the lock while the bind of another fails does not try
// again at once.
func TestWriterAtTheLockSeesAFailedBind(t *testing.T) {
	var binds atomic.Int32
	a := testAllocation(&writeSocket{newScriptedSocket(), func([]byte) (int, error) {
		binds.Add(1)
		return 0, syscall.ENOBUFS
	}}, serverAddr)
	defer a.stop()
	p := a.peerFor(peerAddr)
	a.peerMu.Lock()
	ended := make(chan struct{})
	go func() {
		a.bindAsync(p)
		close(ended)
	}()
	waitForBlocked(t, "(*allocation).bindAsync")
	p.mu.Lock()
	p.bindNext = time.Now().Add(bindRetry)
	p.mu.Unlock()
	a.peerMu.Unlock()
	<-ended
	p.mu.Lock()
	defer p.mu.Unlock()
	require.False(t, p.binding)
	require.Zero(t, binds.Load())
}

// The number of a bind that failed is free for others once the server can have
// it bound no more, also while the peer is there.
func TestNumberOfAnUnboundPeerIsReused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), serverAddr)
		defer a.stop()
		a.nextChan = channelMax
		c := a.newConn(peerAddr)
		defer c.Close()
		a.bindAsync(c.peer)
		time.Sleep(10 * time.Second) // it ends unanswered
		synctest.Wait()
		require.Zero(t, c.peer.ch)
		time.Sleep(chanLifetime + chanReuse - 10*time.Second)
		_, ok := a.takeChannel("other")
		require.False(t, ok, "the server may have it bound")
		c.peer.binding = true
		time.Sleep(10 * time.Second)
		_, ok = a.takeChannel("other")
		require.False(t, ok, "its peer asks for it")
		c.peer.binding = false
		ch, ok := a.takeChannel("other")
		require.True(t, ok)
		require.EqualValues(t, channelMax, ch)
		_, ok = a.takeChannel(c.peer.key)
		require.False(t, ok)
	})
}

// A conn, or its outbound, that ends while it waits for the lock of the shared
// allocation gets none.
func TestConnCanceledAtTheLockGetsNothing(t *testing.T) {
	for _, name := range []string{"conn", "outbound"} {
		t.Run(name, func(t *testing.T) {
			dialer := grantingDialer(t, func(*grantingSocket, stun.Method) (bool, error) { return false, nil })
			cfg := newConfig(serverAddr.String())
			first := dialOne(t, cfg, dialer, &peerDest).(*conn)
			defer first.a.stop()
			defer first.Close()

			canceled, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := canceled
			if name == "outbound" {
				ctx = t.Context()
				dialer = &internet.MaskDialer{OwnerCtx: canceled, DialUDP: dialer.DialUDP}
			}
			e := entryOf(cfg, false)
			e.mu.Lock()
			result := make(chan error, 1)
			go func() {
				a, err := acquire(ctx, cfg, false, dialer)
				if err == nil {
					a.release()
				}
				result <- err
			}()
			waitForBlocked(t, "turn.acquire")
			cancel()
			e.mu.Unlock()
			require.ErrorIs(t, <-result, context.Canceled)
			require.EqualValues(t, 1, first.a.refs.Load())
		})
	}
}

// A dial that gives its socket although the outbound has ended asks the server
// for nothing.
func TestOutboundThatEndsInTheDialSendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var writes atomic.Int32
		sock := &grantingSocket{newScriptedSocket(), func(*grantingSocket, stun.Method) (bool, error) {
			writes.Add(1)
			return true, nil
		}}
		owner, end := context.WithCancel(t.Context())
		cfg := newConfig(serverAddr.String())
		_, err := cfg.WrapPacketConnClient(t.Context(), nil, &peerDest, &internet.MaskDialer{OwnerCtx: owner, DialUDP: func(context.Context, xnet.Destination) (xnet.PacketConn, net.Addr, error) {
			end()
			return sock, serverAddr, nil
		}})
		require.ErrorIs(t, err, context.Canceled)
		synctest.Wait()
		require.False(t, isKept(cfg))
		<-sock.done
		require.Zero(t, writes.Load())
	})
}

// A deadline set after Close leaves no timer behind.
func TestDeadlineAfterCloseIsRefused(t *testing.T) {
	a := testAllocation(newScriptedSocket(), serverAddr)
	defer a.stop()
	a.retain()
	c := a.newConn(peerAddr)
	require.NoError(t, c.SetDeadline(time.Now().Add(time.Hour)))
	require.NoError(t, c.Close())
	for _, set := range []func(time.Time) error{c.SetDeadline, c.SetReadDeadline, c.SetWriteDeadline} {
		require.ErrorIs(t, set(time.Now().Add(time.Hour)), errClosed)
	}
	require.Nil(t, c.rdead.timer)
	require.Nil(t, c.wdead.timer)
}
