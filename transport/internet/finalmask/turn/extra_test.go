package turn

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func TestDisableChannelBind(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	cfg := newConfig(server)
	cfg.DisableChannelBind = true
	pc := dialOne(t, cfg, testDialer(mustAddr(t, server)), &dest)
	defer pc.Close()

	for i := 0; i < 6; i++ {
		_, err := pc.WriteTo([]byte("indication"), nil)
		require.NoError(t, err)
		require.NoError(t, pc.SetReadDeadline(time.Now().Add(3*time.Second)))
		buf := make([]byte, 256)
		n, _, err := pc.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "indication", string(buf[:n]))
	}

	e := entryOf(cfg, false)
	e.mu.Lock()
	a := e.alloc
	e.mu.Unlock()
	p := a.peerFor(pc.(*conn).peer.addr)
	p.mu.Lock()
	ch := p.ch
	p.mu.Unlock()
	require.Zero(t, ch)
}

func TestServerFailover(t *testing.T) {
	server, stop := startServer(t, testUser, testPass)
	defer stop()
	dest, stopEcho := startEcho(t)
	defer stopEcho()

	// Nobody answers at the first address.
	dead, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer dead.Close()
	cfg := &Config{
		Servers: []*Server{
			{Server: dead.LocalAddr().String(), Username: testUser, Password: testPass},
			{Server: server, Username: testUser, Password: testPass},
		},
		Timeout: 700,
		Idle:    1,
	}
	addrs := map[string]net.Addr{server: mustAddr(t, server), dead.LocalAddr().String(): dead.LocalAddr()}
	var dialed []string
	dialer := &internet.MaskDialer{DialUDP: func(ctx context.Context, d xnet.Destination) (xnet.PacketConn, net.Addr, error) {
		dialed = append(dialed, d.NetAddr())
		return testDialer(addrs[d.NetAddr()]).DialUDP(ctx, d)
	}}
	pc := dialOne(t, cfg, dialer, &dest)
	defer pc.Close()
	require.Equal(t, []string{dead.LocalAddr().String(), server}, dialed)
	echo(t, pc, "failover")
}
