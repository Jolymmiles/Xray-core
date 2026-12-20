package xdns

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type UDPResolver struct {
	// ctx outlives the dial that made the resolver and ends with Close or
	// with the resolver's owner, its outbound.
	ctx    context.Context
	cancel context.CancelFunc
	dest   net.Destination
	dialer *internet.MaskDialer

	conn    net.PacketConn
	udpAddr atomic.Pointer[net.UDPAddr]

	readCh  chan []byte
	closeCh chan struct{}
	wg      sync.WaitGroup
	mu      sync.Mutex
}

func NewUDPResolver(ctx context.Context, config *ResolverProto, dialer *internet.MaskDialer) (Resolver, error) {
	dest, err := net.ParseDestination("udp:" + config.Addr)
	if err != nil {
		return nil, err
	}
	connCtx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), dialer.Owner())
	r := &UDPResolver{
		ctx:     connCtx,
		cancel:  cancel,
		dest:    dest,
		dialer:  dialer,
		readCh:  make(chan []byte),
		closeCh: make(chan struct{}),
	}
	if err := r.dial(ctx); err != nil {
		r.Close()
		return nil, err
	}
	// The owner ending closes the resolver as Close does.
	context.AfterFunc(connCtx, r.Close)
	return r, nil
}

func (r *UDPResolver) closed() bool {
	select {
	case <-r.closeCh:
		return true
	default:
		return false
	}
}

func (r *UDPResolver) dial(ctx context.Context) error {
	if r.closed() {
		return errors.New("closed")
	}
	if r.conn != nil {
		return nil
	}
	conn, remoteAddr, err := r.dialer.DialUDP(ctx, r.dest)
	if err != nil {
		return err
	}
	r.conn = conn
	r.udpAddr.Store(remoteAddr.(*net.UDPAddr))
	r.wg.Add(1)
	go r.recv(conn)
	return nil
}

func (r *UDPResolver) recv(conn net.PacketConn) {
	defer r.wg.Done()

	var buf [4096]byte
	for {
		n, _, err := conn.ReadFrom(buf[:])
		if err != nil {
			break
		}
		p := pool4K.Get().([]byte)
		copy(p, buf[:n])
		select {
		case <-r.closeCh:
			pool4K.Put(p[:cap(p)])
		case r.readCh <- p[:n]:
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	_ = conn.Close()
	if r.conn == conn {
		r.conn = nil
	}
}

func (r *UDPResolver) Addr() *net.UDPAddr {
	return r.udpAddr.Load()
}

func (r *UDPResolver) Read(p []byte) (n int, err error) {
	packet, ok := <-r.readCh
	if ok {
		n = copy(p, packet)
		pool4K.Put(packet[:cap(packet)])
		return n, nil
	}
	return 0, io.ErrClosedPipe
}

func (r *UDPResolver) Send(p []byte) {
	r.mu.Lock()
	if err := r.dial(r.ctx); err != nil {
		r.mu.Unlock()
		return
	}
	conn := r.conn
	r.mu.Unlock()
	// Write outside mu: a conn behind dialerProxy can block until Close
	// closes it, and Close needs mu to reach it.
	_, _ = conn.WriteTo(p, r.udpAddr.Load())
}

func (r *UDPResolver) Close() {
	r.mu.Lock()
	if r.closed() {
		r.mu.Unlock()
		return
	}
	close(r.closeCh)
	r.cancel()
	conn := r.conn
	r.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	r.wg.Wait()
	close(r.readCh)
}
