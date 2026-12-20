package xdns

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type TCPResolver struct {
	// ctx outlives the dial that made the resolver and ends with Close or
	// with the resolver's owner, its outbound.
	ctx    context.Context
	cancel context.CancelFunc
	dest   net.Destination
	dialer *internet.MaskDialer

	udpAddr atomic.Pointer[net.UDPAddr]
	readCh  chan []byte
	sendCh  chan []byte
	closeCh chan struct{}
	// done is closed once every worker has returned and readCh is closed.
	done chan struct{}
	wg   sync.WaitGroup
	mu   sync.Mutex
	// conns holds each worker's live connection, so that Close can interrupt
	// a write or read stalled on a peer that stopped reading or answering.
	conns map[net.Conn]struct{}
}

func NewTCPResolver(ctx context.Context, config *ResolverProto, dialer *internet.MaskDialer) (Resolver, error) {
	dest, err := net.ParseDestination("tcp:" + config.Addr)
	if err != nil {
		return nil, err
	}
	connCtx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), dialer.Owner())
	r := &TCPResolver{
		ctx:     connCtx,
		cancel:  cancel,
		dest:    dest,
		dialer:  dialer,
		readCh:  make(chan []byte),
		sendCh:  make(chan []byte),
		closeCh: make(chan struct{}),
		done:    make(chan struct{}),
		conns:   make(map[net.Conn]struct{}),
	}
	go r.run(max(config.Worker, 1))
	// The owner ending closes the resolver as Close does.
	context.AfterFunc(connCtx, r.Close)
	return r, nil
}

func (r *TCPResolver) closed() bool {
	select {
	case <-r.closeCh:
		return true
	default:
		return false
	}
}

func (r *TCPResolver) setaddr(addr net.Addr) {
	switch v := addr.(type) {
	case *net.TCPAddr:
		r.udpAddr.Store(&net.UDPAddr{IP: v.IP, Port: v.Port})
	case *net.UDPAddr:
		r.udpAddr.Store(v)
	}
}

// track registers conn for Close, or reports false when the resolver is
// already closed and conn must not be used.
func (r *TCPResolver) track(conn net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed() {
		return false
	}
	r.conns[conn] = struct{}{}
	return true
}

func (r *TCPResolver) untrack(conn net.Conn) {
	r.mu.Lock()
	delete(r.conns, conn)
	r.mu.Unlock()
	_ = conn.Close()
}

func (r *TCPResolver) read(reader io.Reader, p []byte) (l int, err error) {
	if _, err := io.ReadFull(reader, p[:2]); err != nil {
		return 0, err
	}
	l = int(p[0])<<8 | int(p[1])
	if l == 0 || l > 4096 {
		return 0, errors.New("err resp len ", l)
	}
	if _, err = io.ReadFull(reader, p[:l]); err != nil {
		return 0, err
	}
	return l, nil
}

func (r *TCPResolver) do(conn *net.Conn, buf *[4096 + 2]byte, p []byte) error {
	if *conn == nil {
		c, err := r.dialer.DialTCP(r.ctx, r.dest)
		if err != nil {
			return err
		}
		if !r.track(c) {
			_ = c.Close()
			return errors.New("closed")
		}
		*conn = c
		r.setaddr(c.RemoteAddr())
	}

	c := *conn
	// DNS over TCP prefixes each message with its length (RFC 1035 4.2.2),
	// written with the message in one write (RFC 7766 section 8).
	l := len(p)
	buf[0] = byte(l >> 8)
	buf[1] = byte(l)
	copy(buf[2:], p)
	if _, err := c.Write(buf[:2+l]); err != nil {
		r.untrack(c)
		*conn = nil
		return err
	}

	b := pool4K.Get().([]byte)
	l, err := r.read(c, b)
	if err != nil {
		r.untrack(c)
		*conn = nil
		pool4K.Put(b[:cap(b)])
		return err
	}
	select {
	case <-r.closeCh:
		pool4K.Put(b[:cap(b)])
	case r.readCh <- b[:l]:
	}
	return nil
}

func (r *TCPResolver) worker() {
	defer r.wg.Done()

	var conn net.Conn
	defer func() {
		if conn != nil {
			r.untrack(conn)
		}
	}()
	var buf [4096 + 2]byte
	var p []byte
	for {
		select {
		case <-r.closeCh:
			return
		default:
			select {
			case <-r.closeCh:
				return
			case p = <-r.sendCh:
			}
		}
		if err := r.do(&conn, &buf, p); err != nil && !r.closed() {
			errors.LogInfoInner(context.Background(), err, "XDNS TCP resolver exchange failed")
		}
	}
}

func (r *TCPResolver) run(worker int32) {
	for range worker {
		r.wg.Add(1)
		go r.worker()
	}
	r.wg.Wait()
	close(r.readCh)
	close(r.done)
}

func (r *TCPResolver) Addr() *net.UDPAddr {
	return r.udpAddr.Load()
}

func (r *TCPResolver) Read(p []byte) (n int, err error) {
	packet, ok := <-r.readCh
	if ok {
		n = copy(p, packet)
		pool4K.Put(packet[:cap(packet)])
		return n, nil
	}
	return 0, io.ErrClosedPipe
}

func (r *TCPResolver) Send(p []byte) {
	select {
	case <-r.closeCh:
		return
	default:
		b := make([]byte, len(p))
		copy(b, p)
		select {
		case <-r.closeCh:
			return
		case r.sendCh <- b:
		}
	}
}

// Close stops the workers, interrupting any write or read stalled on a peer,
// and returns once they have all returned.
func (r *TCPResolver) Close() {
	r.mu.Lock()
	if r.closed() {
		r.mu.Unlock()
		<-r.done
		return
	}
	close(r.closeCh)
	r.cancel()
	conns := make([]net.Conn, 0, len(r.conns))
	for conn := range r.conns {
		conns = append(conns, conn)
	}
	r.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	<-r.done
}
