package turn

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// hookSocket calls hook with every STUN message before it is written. The
// message is lost if hook returns false.
type hookSocket struct {
	xnet.PacketConn
	hook func(*stun.Message) bool
}

func (s *hookSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	if m := (&stun.Message{Raw: append([]byte(nil), p...)}); stun.IsMessage(p) && m.Decode() == nil && !s.hook(m) {
		return len(p), nil
	}
	return s.PacketConn.WriteTo(p, addr)
}

func hookDialer(server net.Addr, hook func(*stun.Message) bool) *internet.MaskDialer {
	return &internet.MaskDialer{DialUDP: func(context.Context, xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		return &hookSocket{pc, hook}, server, err
	}}
}

func echo(t *testing.T, pc xnet.PacketConn, payload string) {
	t.Helper()
	require.NoError(t, pc.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := pc.WriteTo([]byte(payload), nil)
	require.NoError(t, err)
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, payload, string(buf[:n]))
}

// A conn that opens while an idle allocation is given back gets another one,
// not that whose socket is about to be closed.
func TestOpenWhileAnIdleAllocationIsGivenBack(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	type opened struct {
		pc  xnet.PacketConn
		err error
	}
	second := make(chan opened, 1)
	var once sync.Once
	var dialer *internet.MaskDialer
	dialer = hookDialer(mustAddr(t, server), func(m *stun.Message) bool {
		if secs, ok := parseLifetime(m); m.Type.Method == stun.MethodRefresh && ok && secs == 0 {
			once.Do(func() {
				pc, err := cfg.WrapPacketConnClient(context.Background(), nil, &dest, dialer)
				second <- opened{pc, err}
			})
		}
		return true
	})
	first := dialOne(t, cfg, dialer, &dest)
	a := first.(*conn).a
	require.NoError(t, first.Close())
	select {
	case got := <-second:
		require.NoError(t, got.err)
		defer got.pc.Close()
		select {
		case <-a.done:
		case <-time.After(5 * time.Second):
			t.Fatal("the idle allocation stays")
		}
		echo(t, got.pc, "second")
	case <-time.After(15 * time.Second):
		t.Fatal("the idle allocation is not given back")
	}
}

// The allocation is built for all conns that wait for it. One that is canceled
// leaves at once, the one that asked first as well, and the others get it.
func TestCanceledOpenLeavesTheSharedBuild(t *testing.T) {
	for _, name := range []string{"first", "second"} {
		t.Run(name, func(t *testing.T) {
			server, stop := startServer(t, testUser, testPass)
			defer stop()
			dest, stopEcho := startEcho(t)
			defer stopEcho()

			cfg := newConfig(server)
			dialing, dial := make(chan struct{}, 2), make(chan struct{})
			plain := testDialer(mustAddr(t, server))
			dialer := &internet.MaskDialer{DialUDP: func(ctx context.Context, d xnet.Destination) (xnet.PacketConn, net.Addr, error) {
				dialing <- struct{}{}
				<-dial
				if err := ctx.Err(); err != nil {
					return nil, nil, err
				}
				return plain.DialUDP(ctx, d)
			}}
			type opened struct {
				pc  xnet.PacketConn
				err error
			}
			open := func(ctx context.Context) <-chan opened {
				result := make(chan opened, 1)
				go func() {
					pc, err := cfg.WrapPacketConnClient(ctx, nil, &dest, dialer)
					result <- opened{pc, err}
				}()
				return result
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var leaves, stays <-chan opened
			if name == "first" {
				leaves = open(ctx)
				<-dialing
				stays = open(context.Background())
			} else {
				stays = open(context.Background())
				<-dialing
				leaves = open(ctx)
			}
			cancel()
			select {
			case got := <-leaves:
				require.ErrorIs(t, got.err, context.Canceled)
			case <-time.After(3 * time.Second):
				t.Error("a canceled open waits for the build")
			}
			close(dial)
			got := <-stays
			require.NoError(t, got.err)
			defer got.pc.Close()
			echo(t, got.pc, "stays")
		})
	}
}

// An allocation that nobody waited for in the end is given back as an idle one.
func TestAbandonedBuildIsGivenBack(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	ctx, cancel := context.WithCancel(context.Background())
	givenBack := make(chan struct{})
	var once sync.Once
	dialer := hookDialer(mustAddr(t, server), func(m *stun.Message) bool {
		cancel()
		if secs, ok := parseLifetime(m); m.Type.Method == stun.MethodRefresh && ok && secs == 0 {
			once.Do(func() { close(givenBack) })
		}
		return true
	})
	pc, err := cfg.WrapPacketConnClient(ctx, nil, &dest, dialer)
	if err == nil { // it was as fast as the cancel
		require.NoError(t, pc.Close())
	}
	select {
	case <-givenBack:
	case <-time.After(15 * time.Second):
		t.Fatal("the allocation of a canceled open stays")
	}
}

func isKept(cfg *Config) bool {
	_, kept := entries.Load(entryKey{cfg, false})
	return kept
}

// Nothing is kept of a config whose allocation is gone or never came: a
// replaced outbound has another, with credentials of its own.
func TestNothingIsKeptOfAnUnusedConfig(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	pc := dialOne(t, cfg, testDialer(mustAddr(t, server)), &dest)
	require.True(t, isKept(cfg))
	a := pc.(*conn).a
	require.NoError(t, pc.Close())
	a.stop()
	require.False(t, isKept(cfg), "after the allocation stopped")

	refused := newConfig(server)
	refused.Servers[0].Password = "bad"
	_, err := refused.WrapPacketConnClient(context.Background(), nil, &dest, testDialer(mustAddr(t, server)))
	require.Error(t, err)
	require.False(t, isKept(refused), "after a failed open")
}

// answeringSocket answers the requests of an allocation with answer; nil is no
// answer.
type answeringSocket struct {
	*scriptedSocket
	from   net.Addr
	answer func(*stun.Message) *stun.Message
}

func (s *answeringSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	m := &stun.Message{Raw: append([]byte(nil), p...)}
	if stun.IsMessage(p) && m.Decode() == nil {
		if resp := s.answer(m); resp != nil {
			go func() {
				select {
				case s.in <- packetFrom{resp.Raw, s.from}:
				case <-s.done:
				}
			}()
		}
	}
	return len(p), nil
}

// A failed bind costs the allocation no channel number for good. The server may
// have bound the number if its answer is lost: the peer asks for it again. It
// may have refused it for being bound to another: the peer asks for the next,
// and the number is free once no binding can be left of it.
func TestFailedBindGivesItsChannelNumberBack(t *testing.T) {
	for _, refused := range []bool{false, true} {
		t.Run(map[bool]string{false: "no answer", true: "refused"}[refused], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 3478}
				var mu sync.Mutex
				var asked []uint16
				works := false
				sock := &answeringSocket{scriptedSocket: newScriptedSocket(), from: server}
				sock.answer = func(m *stun.Message) *stun.Message {
					mu.Lock()
					defer mu.Unlock()
					v, err := m.Get(stun.AttrChannelNumber)
					if err != nil {
						return nil
					}
					ch := uint16(v[0])<<8 | uint16(v[1])
					if len(asked) == 0 || asked[len(asked)-1] != ch {
						asked = append(asked, ch)
					}
					class := stun.ClassSuccessResponse
					if !works {
						if !refused {
							return nil
						}
						class = stun.ClassErrorResponse
					}
					setters := []stun.Setter{stun.NewTransactionIDSetter(m.TransactionID), stun.NewType(stun.MethodChannelBind, class)}
					if class == stun.ClassErrorResponse {
						setters = append(setters, stun.CodeBadRequest)
					}
					return stun.MustBuild(setters...)
				}
				a := testAllocation(sock, server)
				a.nextChan = channelMax - 1
				go a.readLoop()
				defer a.stop()
				p := a.peerFor(&net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 443})
				bind := func() uint16 {
					a.bindAsync(p)
					time.Sleep(40 * time.Second) // past the timeout and bindNext
					p.mu.Lock()
					defer p.mu.Unlock()
					return p.ch
				}
				require.Zero(t, bind())
				require.Zero(t, bind())
				require.Zero(t, bind())
				want := []uint16{channelMax - 1}
				if refused {
					want = append(want, channelMax)
				}
				mu.Lock()
				require.Equal(t, want, asked)
				works = true
				mu.Unlock()
				if refused {
					require.Zero(t, bind(), "a number that another peer may have")
					time.Sleep(chanLifetime + chanReuse)
				}
				require.Equal(t, uint16(channelMax-1), bind())
			})
		})
	}
}

// The relayed address has one family, IPv4 unless asked otherwise (RFC 8656,
// section 7.1), and the server lets it reach peers of that only. The conns to
// IPv6 peers share an allocation of their own.
func TestIPv6PeersHaveAnAllocationOfTheirOwn(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	var mu sync.Mutex
	families := map[uint32]int{}
	dialer := hookDialer(mustAddr(t, server), func(m *stun.Message) bool {
		if m.Type.Method == stun.MethodAllocate {
			mu.Lock()
			defer mu.Unlock()
			v, err := m.Get(stun.AttrRequestedAddressFamily)
			if err != nil {
				families[0]++
			} else {
				families[uint32(v[0])]++
			}
		}
		return true
	})
	cfg := newConfig(server)
	open := func(ip string) *conn {
		dest := xnet.UDPDestination(xnet.ParseAddress(ip), 443)
		return dialOne(t, cfg, dialer, &dest).(*conn)
	}
	v4, v6, again, mapped := open("192.0.2.1"), open("2001:db8::1"), open("2001:db8::2"), open("::ffff:192.0.2.2")
	for _, c := range []*conn{v4, v6, again, mapped} {
		defer c.Close()
	}
	require.NotSame(t, v4.a, v6.a)
	require.Same(t, v6.a, again.a)
	require.Same(t, v4.a, mapped.a)
	mu.Lock()
	require.Equal(t, map[uint32]int{0: 2, 2: 2}, families, "the Allocates of either family, without and with the credentials")
	mu.Unlock()

	// A conn has the relay of one family.
	_, err := v4.WriteTo([]byte("x"), &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443})
	require.ErrorIs(t, err, errFamily)
	require.Len(t, v4.a.snapshot(), 2)
}
