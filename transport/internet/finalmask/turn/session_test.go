package turn

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// stunRecorder keeps every STUN message written to the socket.
type stunRecorder struct {
	xnet.PacketConn
	mu   sync.Mutex
	sent []*stun.Message
}

func (r *stunRecorder) WriteTo(p []byte, addr net.Addr) (int, error) {
	if stun.IsMessage(p) {
		m := &stun.Message{Raw: append([]byte(nil), p...)}
		if m.Decode() == nil {
			r.mu.Lock()
			// A slow host sees requests sent again, with the same ID.
			if !slices.ContainsFunc(r.sent, func(o *stun.Message) bool { return bytes.Equal(o.Raw, m.Raw) }) {
				r.sent = append(r.sent, m)
			}
			r.mu.Unlock()
		}
	}
	return r.PacketConn.WriteTo(p, addr)
}

// Each request and indication has a transaction ID of its own (RFC 8489,
// section 5). With one ID for all, the response to one of two requests in
// flight goes to the other, and the constant marks every packet of the mask
// for whoever watches the path.
func TestMessagesHaveTheirOwnTransactionIDs(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	recorder, serverAddr := &stunRecorder{}, mustAddr(t, server)
	dialer := &internet.MaskDialer{DialUDP: func(context.Context, xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		recorder.PacketConn = pc
		return recorder, serverAddr, err
	}}
	pc := dialOne(t, newConfig(server), dialer, &dest)
	defer pc.Close()
	for range 2 {
		_, err := pc.WriteTo([]byte("x"), nil)
		require.NoError(t, err)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.GreaterOrEqual(t, len(recorder.sent), 5, "two Allocates, a CreatePermission and two Sends")
	seen := map[[stun.TransactionIDSize]byte]string{{}: "the zero value"}
	for _, m := range recorder.sent {
		if other, ok := seen[m.TransactionID]; ok {
			t.Errorf("%s has the transaction ID of %s", m.Type, other)
		}
		seen[m.TransactionID] = m.Type.String()
	}
}

// scriptedSocket is an unconnected socket that receives what a test sends it.
type scriptedSocket struct {
	xnet.PacketConn
	in   chan packetFrom
	done chan struct{}
	once sync.Once
}

type packetFrom struct {
	payload []byte
	from    net.Addr
}

func newScriptedSocket() *scriptedSocket {
	return &scriptedSocket{in: make(chan packetFrom), done: make(chan struct{})}
}

func (s *scriptedSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case d := <-s.in:
		return copy(p, d.payload), d.from, nil
	case <-s.done:
		return 0, nil, net.ErrClosed
	}
}

func (s *scriptedSocket) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

func (s *scriptedSocket) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

func testAllocation(sock xnet.PacketConn, server net.Addr) *allocation {
	return &allocation{
		cfg: &Config{Timeout: 2000}, sock: sock, server: server, done: make(chan struct{}),
		txs: map[[stun.TransactionIDSize]byte]chan *stun.Message{}, peers: map[string]*peer{}, byChan: map[uint16]*peer{}, nextChan: channelMin,
	}
}

// The mask's socket is not connected, so anyone who reaches its port can send
// to it. Only the TURN server's packets are read. A dialer that cannot tell
// the server's address returns an unspecified one, and then all are.
func TestOnlyTheServersPacketsAreRead(t *testing.T) {
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 3478}
	peerAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 443}
	data := func(payload string) []byte {
		m, err := stun.Build(stun.NewType(stun.MethodData, stun.ClassIndication), dataAttr([]byte(payload)), peerAttr(peerAddr.IP, peerAddr.Port))
		require.NoError(t, err)
		return m.Raw
	}
	for name, test := range map[string]struct {
		server net.Addr
		want   []string
	}{
		"known server":   {server, []string{"server", "server, 4 bytes"}},
		"unknown server": {&net.UDPAddr{IP: net.IPv4zero}, []string{"stranger", "other port", "server", "server, 4 bytes"}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sock := newScriptedSocket()
				a := testAllocation(sock, test.server)
				c := a.newConn(peerAddr)
				go a.readLoop()
				defer a.stop()
				for _, d := range []packetFrom{
					{data("stranger"), &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 3478}},
					{data("other port"), &net.UDPAddr{IP: server.IP, Port: 3479}},
					{data("server"), server},
					{data("server, 4 bytes"), &net.UDPAddr{IP: server.IP.To4(), Port: server.Port}},
				} {
					sock.in <- d
				}
				synctest.Wait()
				var got []string
				for len(c.q) > 0 {
					got = append(got, string((<-c.q).payload))
				}
				require.Equal(t, test.want, got)
			})
		})
	}
}

// Setting a deadline moves it for a read or write that waits already, as
// net.PacketConn asks: quic-go ends its read loop so when a transport closes.
func TestDeadlineEndsAWaitingCall(t *testing.T) {
	peerAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 443}
	for name, call := range map[string]func(*conn) error{
		"read":  func(c *conn) error { _, _, err := c.ReadFrom(make([]byte, 16)); return err },
		"write": func(c *conn) error { _, err := c.WriteTo([]byte("x"), nil); return err }, // waits for a permission
	} {
		for _, later := range []time.Duration{0, 300 * time.Millisecond} {
			t.Run(name+" "+later.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := testAllocation(newScriptedSocket(), nil)
					defer a.stop()
					c := a.newConn(peerAddr)
					result := make(chan error, 1)
					go func() { result <- call(c) }()
					synctest.Wait()
					start := time.Now()
					require.NoError(t, c.SetDeadline(start.Add(later)))
					err := <-result
					require.ErrorIs(t, err, os.ErrDeadlineExceeded)
					require.Equal(t, later, time.Since(start))
					var timeout net.Error
					require.True(t, errors.As(err, &timeout) && timeout.Timeout())
					require.ErrorIs(t, call(c), os.ErrDeadlineExceeded, "a call after the deadline")

					// A new deadline replaces the expired one.
					require.NoError(t, c.SetDeadline(start.Add(time.Second)))
					require.ErrorIs(t, call(c), os.ErrDeadlineExceeded)
					require.Equal(t, time.Second, time.Since(start))
				})
			})
		}
	}
}

// An open that waited for another's allocation may find it gone again. It
// builds its own instead of returning no allocation and no error.
func TestAcquireAfterASharedAllocationIsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		errDial := errors.New("the waiter's own dial")
		dialer := &internet.MaskDialer{DialUDP: func(context.Context, xnet.Destination) (xnet.PacketConn, net.Addr, error) {
			return nil, nil, errDial
		}}
		cfg := newConfig("192.0.2.1")
		b := &build{done: make(chan struct{})}
		e := entryOf(cfg, false)
		e.building = b
		result := make(chan error, 1)
		go func() {
			a, err := acquire(context.Background(), cfg, false, dialer)
			if a == nil && err == nil {
				err = errors.New("no allocation and no error")
			}
			result <- err
		}()
		synctest.Wait()
		// The build ends, and the allocation stops before the waiter runs.
		e.mu.Lock()
		e.building = nil
		e.mu.Unlock()
		close(b.done)
		require.ErrorContains(t, <-result, errDial.Error())
	})
}

// maintain picks the idle peers first and evicts them later. A conn that
// joined one in between keeps it, and its replies.
func TestEvictKeepsAPeerAConnJoined(t *testing.T) {
	a := testAllocation(newScriptedSocket(), nil)
	addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 443}
	require.NoError(t, a.newConn(addr).Close())
	idle := a.snapshot()
	require.Len(t, idle, 1)
	c := a.newConn(addr)
	a.evict(idle[0])
	a.deliver(addr, []byte("reply"))
	require.Len(t, c.q, 1, "the reply to a conn that joined an idle peer")

	require.NoError(t, c.Close())
	a.evict(idle[0])
	require.Empty(t, a.snapshot(), "an idle peer stays")
}

// The address of a write may lie in the datagram's pooled buffer, where the
// next datagram's replaces it. A peer outlives the write and keeps its own.
func TestPeerKeepsItsAddress(t *testing.T) {
	a := testAllocation(newScriptedSocket(), nil)
	first := a.newConn(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443})
	addr := &net.UDPAddr{IP: net.IP{198, 51, 100, 7}, Port: 53}
	want := addr.String()
	p, err := first.attach(addr)
	require.NoError(t, err)
	copy(addr.IP, []byte{203, 0, 113, 9})
	addr.Port = 5353
	require.Equal(t, want, p.addr.String())
	require.Equal(t, want, p.key)
}

// Close ends a write that waits for a permission, as it does a read.
func TestCloseEndsAWaitingWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), nil)
		defer a.stop()
		c := a.newConn(&net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 443})
		require.NoError(t, c.SetWriteDeadline(time.Now().Add(time.Second)))
		result := make(chan error, 1)
		go func() {
			_, err := c.WriteTo([]byte("x"), nil)
			result <- err
		}()
		synctest.Wait()
		start := time.Now()
		require.NoError(t, c.Close())
		require.ErrorIs(t, <-result, errClosed)
		require.Zero(t, time.Since(start))
	})
}

// The server keeps a channel bound to its peer for a while after the client
// drops the peer, so its number goes to no other peer before that is over. A
// peer with a bind in flight is not dropped: the bind would register the
// channel on it.
func TestEvictedChannelIsNotReusedWhileBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := testAllocation(newScriptedSocket(), nil)
		addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 443}
		require.NoError(t, a.newConn(addr).Close())
		p := a.peerFor(addr)
		p.binding = true
		a.evict(p)
		require.Len(t, a.snapshot(), 1, "a peer with a bind in flight")
		p.binding = false

		ch, ok := a.takeChannel(p.key)
		require.True(t, ok)
		bound := func() {
			p.ch, p.chUntil, p.chHeld = ch, time.Now().Add(chanLifetime), time.Now().Add(chanLifetime+chanReuse)
			a.byChan[ch] = p
		}
		bound()
		a.evict(p)
		require.Empty(t, a.snapshot())
		take := func(key string) uint16 {
			ch, ok := a.takeChannel(key)
			require.True(t, ok)
			return ch
		}
		require.NotEqual(t, ch, take("other"), "the server has it bound")
		require.Equal(t, ch, take(p.key), "the peer is back: the server refuses it any other")

		p = a.peerFor(addr)
		bound()
		a.evict(p)
		time.Sleep(15*time.Minute - time.Second) // RFC 8656, section 12
		require.NotEqual(t, ch, take("other"), "the server may have it bound")
		time.Sleep(time.Second)
		require.Equal(t, ch, take("other"), "the binding is over")
	})
}
