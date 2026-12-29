package wireguard

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
)

func newTestTransit() *transit {
	dev, b := &netTun{}, &bind{}
	connectTransit(dev, b)
	return b.transit
}

func TestTransitWaitsForRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transit, closed := newTestTransit(), make(chan struct{})
		took := func() time.Duration {
			start := time.Now()
			require.True(t, transit.enter(closed))
			return time.Since(start)
		}
		for range transitMost {
			require.Zero(t, took())
		}
		// one leaves, one has room
		time.AfterFunc(transitPatience/2, func() {
			transit.sending.Add(1)
			transit.leave(1)
		})
		require.Equal(t, transitPatience/2, took())
		// what the socket takes long for is still inside
		transit.sending.Add(1)
		time.AfterFunc(time.Second, func() { transit.leave(3) })
		require.Equal(t, time.Second, took())
		require.EqualValues(t, transitMost-2, transit.inside.Load())
		require.Zero(t, took())
		require.Zero(t, took())
		// all of them were dropped. The others are not held up for longer than that
		require.Equal(t, time.Millisecond, took())
		require.EqualValues(t, 1, transit.inside.Load())
		// a handshake was not inside
		transit.sending.Add(1)
		transit.leave(2)
		require.Zero(t, transit.inside.Load())
		for range transitMost {
			require.Zero(t, took())
		}
		transit.sending.Add(1)
		time.AfterFunc(time.Second, func() { close(closed) })
		require.False(t, transit.enter(closed))
	})
}

// A device drops packets and does not say so. While others leave all the time, those do not take the room for good
func TestTransitForgetsDroppedPackets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transit, closed := newTestTransit(), make(chan struct{})
		var held, most atomic.Int32
		entered := func(yes bool) { // the device has it for 100 us
			most.Store(max(most.Load(), held.Add(1)))
			time.AfterFunc(100*time.Microsecond, func() {
				if held.Add(-1); yes {
					transit.sending.Add(1)
					transit.leave(1)
				}
			})
		}
		// one of a thousand is for a peer that is gone
		speed := func(packets int) time.Duration {
			start := time.Now()
			for n := range packets {
				require.True(t, transit.enter(closed))
				entered(n%1000 != 0)
			}
			return time.Since(start) / time.Duration(packets)
		}
		speed(100_000)
		require.Less(t, speed(100_000), 100*time.Microsecond/(transitMost/2))
		require.LessOrEqual(t, most.Load(), int32(transitMost))
	})
}

// Start of a server can be called again after it has failed. The device of the first time still reads then
func TestTransitStaysTheSame(t *testing.T) {
	tun, _, err := CreateNetTUN(t.Context(), []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1280, nil)
	require.NoError(t, err)
	var first, second bind
	connectTransit(tun, &first)
	read := make(chan struct{})
	go func() {
		defer close(read)
		tun.Read([][]byte{make([]byte, 1280)}, []int{0}, 0)
	}()
	connectTransit(tun, &second)
	require.NoError(t, tun.Close())
	<-read
	require.NotNil(t, first.transit)
	require.Same(t, first.transit, second.transit)
}

// The device of a Start that failed reads beside that of the next one
func TestTransitWithTwoReaders(t *testing.T) {
	const packets = 5000
	dev, first, second := &netTun{closed: make(chan struct{}), packets: make(chan *buf.Buffer, transitMost)}, &bind{}, &bind{}
	connectTransit(dev, first)
	connectTransit(dev, second)
	read := make(chan struct{}, 2*packets)
	var readers sync.WaitGroup
	t.Cleanup(func() {
		close(dev.closed)
		readers.Wait()
		for len(dev.packets) > 0 {
			(<-dev.packets).Release()
		}
	})
	for _, b := range []*bind{first, second} {
		readers.Go(func() {
			for {
				if _, err := dev.Read([][]byte{make([]byte, 16)}, []int{0}, 0); err != nil {
					return // closed
				}
				b.transit.sending.Add(1)
				b.transit.leave(1)
				read <- struct{}{}
			}
		})
	}
	deadline := time.After(10 * time.Second)
	for sent, done := 0, 0; done < 2*packets; {
		if sent < 2*packets && len(dev.packets) < cap(dev.packets) { // nobody else sends
			dev.packets <- buf.New()
			sent++
			continue
		}
		select {
		case <-read:
			done++
		case <-deadline:
			t.Fatal("only ", done, " packets were read")
		}
	}
}

// The devices of both sides have the limit. TestRemovedOutboundClosesTUNOnce checks the client
func TestServerLimitsTransit(t *testing.T) {
	dev, _, err := CreateNetTUN(t.Context(), []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1280, nil)
	require.NoError(t, err)
	s := &Server{
		ctx: t.Context(), tun: dev, src: xnet.UDPDestination(xnet.LocalHostIP, 0), conf: &DeviceConfig{SecretKey: newTestWireGuardKey(t)},
		streamSettings: &internet.MemoryStreamConfig{}, users: &utils.TypedSyncMap[[32]byte, *protocol.MemoryUser]{}, presence: newWireGuardPresence(),
	}
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	require.NoError(t, s.Start())
	require.NotNil(t, dev.(*netTun).transit)
}

// gatedConn is a socket that takes nothing while gate is locked
type gatedConn struct {
	net.PacketConn
	gate chan struct{}
	sent atomic.Int32
}

func (c *gatedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.gate <- struct{}{}
	defer func() { <-c.gate }()
	c.sent.Add(1)
	return c.PacketConn.WriteTo(p, addr)
}

// A device has 64 KB for every packet that it holds, so what a slow socket has not taken waits in the netTun, and all of
// it is sent in the end
func TestDeviceHoldsFewPackets(t *testing.T) {
	const packets = 1000
	type end struct {
		dev  *netTun
		wg   *device.Device
		conn *gatedConn
		key  [32]byte
	}
	addrs := [2]netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	var ends [2]end
	for i := range ends {
		e := &ends[i]
		e.key[0], e.key[31] = byte(8*(i+1)), 64
		tun, _, err := CreateNetTUN(t.Context(), addrs[i:i+1], nil, 1280, nil)
		require.NoError(t, err)
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		e.conn = &gatedConn{PacketConn: conn, gate: make(chan struct{}, 1)}
		b := &bind{ctx: t.Context(), listenFunc: func(context.Context) (net.PacketConn, error) { return e.conn, nil }}
		connectTransit(tun, b)
		e.dev = tun.(*netTun)
		e.wg = device.NewDevice(tun, b, device.NewLogger(device.LogLevelError, ""))
		t.Cleanup(e.wg.Close)
	}
	for i := range ends {
		e, other := &ends[i], &ends[1-i]
		public, err := curve25519.X25519(other.key[:], curve25519.Basepoint)
		require.NoError(t, err)
		require.NoError(t, e.wg.IpcSet("private_key="+hex.EncodeToString(e.key[:])+"\npublic_key="+hex.EncodeToString(public)+
			"\nendpoint="+other.conn.LocalAddr().String()+"\nallowed_ip="+addrs[1-i].String()+"/32\n"))
		require.NoError(t, e.wg.Up())
	}
	from := &ends[0]
	packet := udpPacket(netip.AddrPortFrom(addrs[0], 1), netip.AddrPortFrom(addrs[1], 2), make([]byte, 1000))
	require.NoError(t, from.dev.WritePacket(packet, nil))
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		state, err := ends[1].wg.IpcGet()
		require.NoError(t, err)
		_, rx, _ := strings.Cut(state, "rx_bytes=")
		rx, _, _ = strings.Cut(rx, "\n")
		n, err := strconv.Atoi(rx)
		require.NoError(t, err)
		require.Greater(t, n, 1000)
	}, 10*time.Second, time.Millisecond, "no handshake")

	from.conn.gate <- struct{}{}
	before := from.conn.sent.Load()
	open := sync.OnceFunc(func() { <-from.conn.gate })
	t.Cleanup(open)
	for range packets {
		require.NoError(t, from.dev.WritePacket(packet, nil))
	}
	waiting := func() int { return len(from.dev.packets) }
	require.Eventually(t, func() bool { return from.dev.transit.inside.Load() == transitMost }, 10*time.Second, time.Millisecond)
	// the handshake left as well, and a packet that the device makes itself can have, though they were not of the stack
	require.Never(t, func() bool { return waiting() < packets-transitMost-2 }, 100*time.Millisecond, time.Millisecond, "the device has taken more")
	open()
	require.Eventually(t, func() bool { return from.conn.sent.Load() >= before+packets }, 10*time.Second, time.Millisecond, "not all were sent")
	require.Eventually(t, func() bool { return from.dev.transit.inside.Load() <= 1 }, 10*time.Second, time.Millisecond)
}
