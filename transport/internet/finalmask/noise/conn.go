package noise

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
)

const asciiLetters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

type noiseConn struct {
	net.PacketConn
	config  *Config
	script  *scriptEngine
	peers   map[string]*noisePeer
	mu      sync.Mutex // guards peers
	counter atomic.Uint32

	closed    chan struct{} // ends the delays of the noise under way
	closeOnce sync.Once
}

// noisePeer is an address noise goes to. Its lock is held while the noise is
// sent, so what follows to the same address waits for it, and nothing else.
type noisePeer struct {
	mu     sync.Mutex
	expiry time.Time // zero before the first noise
}

func (c *noiseConn) peer(addr string) *noisePeer {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.peers[addr]
	if p == nil {
		p = new(noisePeer)
		c.peers[addr] = p
	}
	return p
}

func NewConnClient(c *Config, raw net.PacketConn) (net.PacketConn, error) {
	conn := &noiseConn{
		PacketConn: raw,
		config:     c,
		peers:      make(map[string]*noisePeer),
		closed:     make(chan struct{}),
	}
	if c.Script != "" {
		engine, err := c.engine()
		if err != nil {
			return nil, errors.New("failed to initialize the noise script ", c.Script).Base(err)
		}
		conn.script = engine
	}
	return conn, nil
}

func NewConnServer(c *Config, raw net.PacketConn) (net.PacketConn, error) {
	return NewConnClient(c, raw)
}

func (c *noiseConn) buildPacket(item *Item) []byte {
	if len(item.Segments) == 0 {
		if item.RandMax > 0 {
			buf := make([]byte, crypto.RandBetween(item.RandMin, item.RandMax))
			crypto.RandBytesBetween(buf, byte(item.RandRangeMin), byte(item.RandRangeMax))
			return buf
		}
		return item.Packet
	}
	var out []byte
	for _, seg := range item.Segments {
		out = append(out, c.buildSegment(seg)...)
	}
	return out
}

func (c *noiseConn) buildSegment(seg *Segment) []byte {
	switch seg.Kind {
	case Segment_BYTES:
		return seg.Bytes
	case Segment_TIMESTAMP:
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(time.Now().Unix()))
		return b
	case Segment_COUNTER:
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, c.counter.Add(1))
		return b
	case Segment_NONCE:
		b := make([]byte, 8)
		common.Must2(rand.Read(b))
		return b
	default:
		size := crypto.RandBetween(seg.MinSize, seg.MaxSize+1)
		if size <= 0 {
			return nil
		}
		buf := make([]byte, size)
		switch seg.Kind {
		case Segment_RANDOM_ASCII:
			common.Must2(rand.Read(buf))
			for i := range buf {
				buf[i] = asciiLetters[int(buf[i])%len(asciiLetters)]
			}
		case Segment_RANDOM_DIGIT:
			common.Must2(rand.Read(buf))
			for i := range buf {
				buf[i] = '0' + buf[i]%10
			}
		default:
			common.Must2(rand.Read(buf))
		}
		return buf
	}
}

func (c *noiseConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	peer := c.peer(addr.String())
	peer.mu.Lock()
	defer peer.mu.Unlock()

	if peer.expiry.IsZero() || (c.config.ResetMax > 0 && time.Now().After(peer.expiry)) {
		c.sendNoise(addr)
	}

	peer.expiry = time.Now().Add(time.Duration(crypto.RandBetween(c.config.ResetMin, c.config.ResetMax)) * time.Second)

	if !c.wait(0) {
		return 0, net.ErrClosed
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *noiseConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

// wait reports whether the connection is still open after the delay.
func (c *noiseConn) wait(delay time.Duration) bool {
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-c.closed:
		}
	}
	select {
	case <-c.closed:
		return false
	default:
		return true
	}
}

func (c *noiseConn) sendNoise(addr net.Addr) {
	if c.script != nil {
		packets, err := c.script.packets(addr.String(), nil)
		if err != nil {
			errors.LogWarningInner(context.Background(), err, "the noise script produced no packets")
			return
		}
		for _, packet := range packets {
			c.PacketConn.WriteTo(packet.packet, addr)
			if !c.wait(packet.delay) {
				return
			}
		}
		return
	}
	for _, item := range c.config.Items {
		c.PacketConn.WriteTo(c.buildPacket(item), addr)
		if !c.wait(time.Duration(crypto.RandBetween(item.DelayMin, item.DelayMax)) * time.Millisecond) {
			return
		}
	}
}
