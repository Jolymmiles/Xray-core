package internet

import (
	"context"
	goerrors "errors"
	stdnet "net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// CanListenPorts reports whether WithListenPorts works on this system.
const CanListenPorts = true

const (
	udpBatchSize = 8
	// udpPortsHomes bounds the remembered clients: spoofed senders could
	// otherwise fill the memory. A forgotten one is known again by its next
	// datagram.
	udpPortsHomes = 1 << 16
)

// udpBatch is what one read of a socket brought, or the error it ended with.
type udpBatch struct {
	messages []ipv4.Message // all of them, whatever was read
	n, next  int
	err      error
}

var udpBatches = sync.Pool{New: func() any {
	b := &udpBatch{messages: make([]ipv4.Message, udpBatchSize)}
	for i := range b.messages {
		b.messages[i].Buffers = [][]byte{make([]byte, 8192)}
		b.messages[i].OOB = make([]byte, 128)
	}
	return b
}}

// udpPortsConn is one packet connection on several ports of an address. It
// answers a client from the port the client sent to last, the only one a NAT or
// a firewall on the way lets through. QUIC takes it for a UDP socket: it reads
// batches with control messages and sends with segmentation offload.
type udpPortsConn struct {
	sockets  []*net.UDPConn
	batches  chan *udpBatch
	closed   chan struct{}
	readers  sync.WaitGroup
	close    func() error
	deadline readDeadline

	reading sync.Mutex
	batch   *udpBatch // the rest of the last one, under reading

	mu    sync.RWMutex
	homes map[netip.AddrPort]*net.UDPConn // clients of another port than the first
}

func listenUDPPorts(ctx context.Context, addr *net.UDPAddr, ports []net.Port, sockopt *SocketConfig) (net.PacketConn, error) {
	c := &udpPortsConn{
		batches: make(chan *udpBatch),
		closed:  make(chan struct{}),
		homes:   make(map[netip.AddrPort]*net.UDPConn),
	}
	c.close = sync.OnceValue(c.closeAll)
	for _, port := range ports {
		conn, err := ListenSystemUDP(ctx, &net.UDPAddr{IP: addr.IP, Port: int(port), Zone: addr.Zone}, sockopt)
		if err != nil {
			_ = c.Close()
			return nil, errors.New("failed to listen on UDP port ", port).Base(err)
		}
		socket, ok := conn.(*net.UDPConn)
		if !ok {
			_ = conn.Close()
			_ = c.Close()
			return nil, errors.New("not a UDP socket on port ", port)
		}
		c.sockets = append(c.sockets, socket)
	}
	for _, socket := range c.sockets {
		c.readers.Go(func() { c.read(socket) })
	}
	return c, nil
}

// read hands on what comes in on one socket. It takes buffers when there is
// something to read: most ports of a wide range are silent.
func (c *udpPortsConn) read(socket *net.UDPConn) {
	raw, err := socket.SyscallConn()
	if err != nil {
		return
	}
	reader := ipv4.NewPacketConn(socket)
	for {
		if err := raw.Read(readable); err != nil {
			return // closed
		}
		b := udpBatches.Get().(*udpBatch)
		b.next = 0
		b.n, b.err = reader.ReadBatch(b.messages, 0)
		if goerrors.Is(b.err, stdnet.ErrClosed) {
			udpBatches.Put(b)
			return
		}
		if b.err == nil {
			c.settle(b.messages[:b.n], socket)
		}
		select {
		case c.batches <- b:
		case <-c.closed:
			udpBatches.Put(b)
			return
		}
	}
}

func readable(fd uintptr) bool {
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
	return n != 0 || err != nil
}

// settle notes the socket the senders of messages use now.
func (c *udpPortsConn) settle(messages []ipv4.Message, socket *net.UDPConn) {
	var last netip.AddrPort
	for i := range messages {
		addr, ok := messages[i].Addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		client := clientOf(addr)
		if client == last {
			continue
		}
		last = client
		c.mu.RLock()
		home := c.homes[client]
		c.mu.RUnlock()
		if home == socket || home == nil && socket == c.sockets[0] {
			continue
		}
		c.mu.Lock()
		if socket == c.sockets[0] {
			delete(c.homes, client)
		} else {
			if home == nil && len(c.homes) >= udpPortsHomes {
				for other := range c.homes {
					delete(c.homes, other)
					break
				}
			}
			c.homes[client] = socket
		}
		c.mu.Unlock()
	}
}

func clientOf(addr *net.UDPAddr) netip.AddrPort {
	client := addr.AddrPort()
	return netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
}

func (c *udpPortsConn) home(addr *net.UDPAddr) *net.UDPConn {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if socket := c.homes[clientOf(addr)]; socket != nil {
		return socket
	}
	return c.sockets[0]
}

// take calls use with what is read and not handed on yet, which it must not
// keep, and use returns how many messages it took.
func (c *udpPortsConn) take(use func([]ipv4.Message) int) error {
	c.reading.Lock()
	defer c.reading.Unlock()
	if c.batch == nil {
		passed := c.deadline.wait()
		select { // a deadline that has passed comes first, as with a socket
		case <-passed:
			return os.ErrDeadlineExceeded
		case <-c.closed:
			return stdnet.ErrClosed
		default:
		}
		select {
		case c.batch = <-c.batches:
		case <-passed:
			return os.ErrDeadlineExceeded
		case <-c.closed:
			return stdnet.ErrClosed
		}
	}
	b := c.batch
	err := b.err
	if err == nil {
		b.next += use(b.messages[b.next:b.n])
	}
	if err != nil || b.next >= b.n {
		c.batch = nil
		udpBatches.Put(b)
	}
	return err
}

func copyMessage(p, oob []byte, m *ipv4.Message) (n, oobn, flags int, addr net.Addr) {
	n, oobn, flags = copy(p, m.Buffers[0][:m.N]), copy(oob, m.OOB[:m.NN]), m.Flags
	if n < m.N {
		flags |= unix.MSG_TRUNC
	}
	return n, oobn, flags, m.Addr
}

// ReadBatch fills messages with what one socket has received.
func (c *udpPortsConn) ReadBatch(messages []ipv4.Message, _ int) (n int, err error) {
	err = c.take(func(read []ipv4.Message) int {
		n = min(len(messages), len(read))
		for i := range n {
			m := &messages[i]
			m.N, m.NN, m.Flags, m.Addr = copyMessage(m.Buffers[0], m.OOB, &read[i])
		}
		return n
	})
	return n, err
}

func (c *udpPortsConn) ReadMsgUDP(p, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	err = c.take(func(read []ipv4.Message) int {
		var from net.Addr
		n, oobn, flags, from = copyMessage(p, oob, &read[0])
		addr, _ = from.(*net.UDPAddr)
		return 1
	})
	return n, oobn, flags, addr, err
}

func (c *udpPortsConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, _, _, addr, err := c.ReadMsgUDP(p, nil)
	if err != nil {
		return 0, nil, err
	}
	return n, addr, nil
}

func (c *udpPortsConn) WriteMsgUDP(p, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	return c.home(addr).WriteMsgUDP(p, oob, addr)
}

func (c *udpPortsConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, syscall.EINVAL
	}
	return c.home(udpAddr).WriteTo(p, udpAddr)
}

func (c *udpPortsConn) Close() error { return c.close() }

func (c *udpPortsConn) closeAll() error {
	close(c.closed)
	errs := c.each((*net.UDPConn).Close)
	c.readers.Wait()
	return errs
}

func (c *udpPortsConn) each(f func(*net.UDPConn) error) error {
	var errs []error
	for _, socket := range c.sockets {
		errs = append(errs, f(socket))
	}
	return errors.Combine(errs...)
}

// LocalAddr returns the address with the first port.
func (c *udpPortsConn) LocalAddr() net.Addr { return c.sockets[0].LocalAddr() }

func (c *udpPortsConn) SetReadBuffer(bytes int) error {
	return c.each(func(s *net.UDPConn) error { return s.SetReadBuffer(bytes) })
}

func (c *udpPortsConn) SetWriteBuffer(bytes int) error {
	return c.each(func(s *net.UDPConn) error { return s.SetWriteBuffer(bytes) })
}

func (c *udpPortsConn) SetDeadline(t time.Time) error {
	c.deadline.set(t)
	return c.SetWriteDeadline(t)
}

func (c *udpPortsConn) SetReadDeadline(t time.Time) error {
	c.deadline.set(t)
	return nil
}

func (c *udpPortsConn) SetWriteDeadline(t time.Time) error {
	return c.each(func(s *net.UDPConn) error { return s.SetWriteDeadline(t) })
}

// SyscallConn returns a connection that controls every socket.
func (c *udpPortsConn) SyscallConn() (syscall.RawConn, error) {
	all := make(rawConns, len(c.sockets))
	for i, socket := range c.sockets {
		raw, err := socket.SyscallConn()
		if err != nil {
			return nil, err
		}
		all[i] = raw
	}
	return all, nil
}

type rawConns []syscall.RawConn

func (r rawConns) Control(f func(fd uintptr)) error {
	for _, raw := range r {
		if err := raw.Control(f); err != nil {
			return err
		}
	}
	return nil
}

func (rawConns) Read(func(fd uintptr) bool) error  { return syscall.EINVAL }
func (rawConns) Write(func(fd uintptr) bool) error { return syscall.EINVAL }
