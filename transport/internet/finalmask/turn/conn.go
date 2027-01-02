package turn

import (
	"context"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
)

type conn struct {
	a    *allocation
	peer *peer
	port int // that the conn was dialed to; addressPortStrategy may replace it
	q    chan datagram

	mu    sync.Mutex
	peers map[*peer]struct{}

	rdead deadline
	wdead deadline

	once   sync.Once
	closed atomic.Bool
	done   chan struct{}

	drops xnet.DropLog
}

// datagram is a payload relayed to a conn and the peer it came from: a conn
// that wrote to more than one peer reads from each.
type datagram struct {
	payload []byte
	from    *net.UDPAddr
}

func (a *allocation) newConn(addr *net.UDPAddr) *conn {
	c := &conn{
		a:    a,
		q:    make(chan datagram, 256),
		done: make(chan struct{}),
		port: addr.Port,
	}
	c.peer = a.join(addr, c)
	c.peers = map[*peer]struct{}{c.peer: {}}
	return c
}

func (c *conn) push(from *net.UDPAddr, payload []byte) {
	if c.closed.Load() {
		return
	}
	b := make([]byte, len(payload))
	copy(b, payload)
	select {
	case c.q <- datagram{payload: b, from: from}:
	default:
	}
}

// attach returns the peer of addr, whose datagrams the conn reads from now on.
func (c *conn) attach(addr *net.UDPAddr) (*peer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return nil, errClosed // Close has left the peers, or is about to
	}
	p := c.a.join(addr, c)
	c.peers[p] = struct{}{}
	return p, nil
}

func (c *conn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.closed.Load() {
		return 0, nil, errClosed
	}
	expired := c.rdead.wait()
	select {
	case <-expired:
		return 0, nil, errReadTimeout
	default:
	}
	for {
		select {
		case d := <-c.q:
			if len(d.payload) > len(p) {
				// Drop it and read the next, as the raw UDP paths of the
				// fork drop a datagram longer than their read: an error
				// would end their session (docs/FORK.md).
				if c.drops.Due() {
					errors.LogDebug(context.Background(), "[turn] dropped a relayed datagram longer than the ", len(p), " bytes a read takes")
				}
				continue
			}
			return copy(p, d.payload), d.from, nil
		case <-expired:
			return 0, nil, errReadTimeout
		case <-c.done:
			return 0, nil, errClosed
		case <-c.a.done:
			return 0, nil, errClosed
		}
	}
}

func (c *conn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, errClosed
	}
	expired := c.wdead.wait()
	select {
	case <-expired:
		return 0, errWriteTimeout
	default:
	}
	target := c.peer
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil && ua.IP != nil {
		// The unspecified address is that of the conn's own peer, which the
		// caller knows by its domain only, and port 0 its port.
		own := ua.IP.IsUnspecified()
		samePort := ua.Port == target.addr.Port || own && (ua.Port == 0 || ua.Port == c.port)
		if !samePort || !own && !ua.IP.Equal(target.addr.IP) {
			if own {
				ua = &net.UDPAddr{IP: target.addr.IP, Port: ua.Port}
			}
			if isIPv6(ua.IP) != c.a.ipv6 {
				// An error would end the session of a raw path, with its
				// other peers.
				if c.drops.Due() {
					errors.LogInfoInner(context.Background(), errFamily, "[turn] dropped a datagram to ", ua.String()) // ua may lie in a pooled buffer
				}
				return len(p), nil
			}
			var err error
			if target, err = c.attach(ua); err != nil {
				return 0, err
			}
		}
	}
	return c.a.send(target, p, c.done, expired)
}

func (c *conn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		close(c.done)
		c.rdead.close()
		c.wdead.close()
		c.mu.Lock()
		for p := range c.peers {
			p.mu.Lock()
			delete(p.conns, c)
			p.mu.Unlock()
		}
		c.mu.Unlock()
		c.a.release()
	})
	return nil
}

func (c *conn) LocalAddr() net.Addr {
	if c.a.relayed != nil {
		return c.a.relayed
	}
	return c.peer.addr
}

func (c *conn) SetDeadline(t time.Time) error {
	if err := c.rdead.set(t); err != nil {
		return err
	}
	return c.wdead.set(t)
}

func (c *conn) SetReadDeadline(t time.Time) error {
	return c.rdead.set(t)
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	return c.wdead.set(t)
}

var (
	errReadTimeout  = &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
	errWriteTimeout = &net.OpError{Op: "write", Net: "udp", Err: os.ErrDeadlineExceeded}
)

// deadline is a read or write deadline that also ends the calls waiting when
// it is set. The zero value is no deadline.
type deadline struct {
	mu      sync.Mutex
	timer   *time.Timer
	expired chan struct{} // closed at the deadline
	closed  bool          // with the conn
}

// close takes the deadline away and lets no other be set.
func (d *deadline) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.setLocked(time.Time{})
	d.closed = true
}

func (d *deadline) set(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errClosed
	}
	d.setLocked(t)
	return nil
}

func (d *deadline) setLocked(t time.Time) {
	if d.timer != nil {
		if !d.timer.Stop() {
			<-d.expired // the timer has fired and closes it
		}
		d.timer = nil
	}
	// The calls that wait hold the channel, so only an expired one is replaced.
	expired := d.waitLocked()
	select {
	case <-expired:
		d.expired = nil
		expired = d.waitLocked()
	default:
	}
	if t.IsZero() {
		return
	}
	if delay := time.Until(t); delay > 0 {
		d.timer = time.AfterFunc(delay, func() { close(expired) })
	} else {
		close(expired)
	}
}

// wait returns the channel that closes at the deadline.
func (d *deadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.waitLocked()
}

func (d *deadline) waitLocked() chan struct{} {
	if d.expired == nil {
		d.expired = make(chan struct{})
	}
	return d.expired
}

var _ xnet.PacketConn = (*conn)(nil)
