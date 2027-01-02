package noise

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// heldPacketConn holds the writes to one address until release is closed.
type heldPacketConn struct {
	fakePacketConn
	held    string
	writing chan struct{}
	release chan struct{}
}

func (c *heldPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr.String() == c.held {
		c.writing <- struct{}{}
		<-c.release
	}
	return c.fakePacketConn.WriteTo(p, addr)
}

// One lock was held for all peers while the noise for one of them went out,
// its delays included. A server sent nobody anything for that long, and a
// Hysteria listener that says goodbye to its idle clients took the delays of
// all of them one after the other.
func TestNoiseForOnePeerDoesNotHoldTheOthers(t *testing.T) {
	first, second := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 2}
	raw := &heldPacketConn{held: first.String(), writing: make(chan struct{}, 8), release: make(chan struct{})}
	conn, err := NewConnServer(&Config{Items: []*Item{{Packet: []byte("noise")}}}, raw)
	if err != nil {
		t.Fatal(err)
	}
	write := func(addr net.Addr) chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if _, err := conn.WriteTo([]byte("data"), addr); err != nil {
				t.Error(err)
			}
		}()
		return done
	}
	release := sync.OnceFunc(func() { close(raw.release) })
	t.Cleanup(release)
	held := write(first)
	select {
	case <-raw.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("the first peer is sent nothing")
	}
	select {
	case <-write(second):
	case <-time.After(5 * time.Second):
		t.Error("a peer waits for the noise of another one")
	}
	release()
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the write to the first peer does not end")
	}
}

// A server keeps an entry for each address it ever answered, so the entry must
// not hold the noise that a script made for it.
func TestPeersDoNotKeepTheirNoise(t *testing.T) {
	script := filepath.Join(t.TempDir(), "noise.lua")
	require.NoError(t, os.WriteFile(script, []byte(`function HandleNoise(plan, address)
	for i = 1, 5 do plan:AddRandom(1200) end
end`), 0o600))
	conn, err := NewConnServer(&Config{Script: script}, discardPacketConn{})
	require.NoError(t, err)
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	write := func(from, to int) {
		for i := from; i < to; i++ {
			_, err := conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(10, 0, byte(i>>8), byte(i)), Port: 1})
			require.NoError(t, err)
		}
	}
	write(0, 100) // what the script engine itself keeps
	before := heap()
	const peers = 5000
	write(100, 100+peers)
	after := heap()
	runtime.KeepAlive(conn)
	require.Less(t, after, before+peers*1024)
}

type discardPacketConn struct{ net.PacketConn }

func (discardPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

// closablePacketConn is a socket that takes writes until it is closed.
type closablePacketConn struct {
	discardPacketConn
	wrote  chan string
	closed chan struct{}
}

func (c *closablePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case c.wrote <- string(p):
		return len(p), nil
	}
}

func (c *closablePacketConn) Close() error {
	close(c.closed)
	return nil
}

// The delays of a plan can add up to minutes; a write in them ends with the
// connection, and nothing more of the plan is made.
func TestCloseEndsTheNoise(t *testing.T) {
	script := filepath.Join(t.TempDir(), "noise.lua")
	require.NoError(t, os.WriteFile(script, []byte(`function HandleNoise(plan, address)
	for i = 1, 3 do plan:Add("noise", 60000) end
end`), 0o600))
	item := &Item{Packet: []byte("noise"), DelayMin: 60000, DelayMax: 60000}
	for name, config := range map[string]*Config{"items": {Items: []*Item{item, item, item}}, "script": {Script: script}} {
		t.Run(name, func(t *testing.T) {
			raw := &closablePacketConn{wrote: make(chan string, 8), closed: make(chan struct{})}
			conn, err := NewConnServer(config, raw)
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() {
				_, err := conn.WriteTo([]byte("data"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1})
				done <- err
			}()
			select {
			case <-raw.wrote:
			case <-time.After(5 * time.Second):
				t.Fatal("no noise is sent")
			}
			require.NoError(t, conn.Close())
			select {
			case err := <-done:
				require.ErrorIs(t, err, net.ErrClosed)
			case <-time.After(5 * time.Second):
				t.Fatal("the write waits out the delays of a closed connection")
			}
			require.Empty(t, raw.wrote)
		})
	}
}
