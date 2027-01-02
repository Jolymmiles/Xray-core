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
	// udpBatches bounds the batches of a connection, each of udpBatchSize
	// datagrams (WithListenPorts says how long they can be). A socket
	// whose datagrams find none keeps them, as when nobody reads.
	udpBatches = 16
)

// udpBatch is what one read of a socket brought, or the error it ended with.
type udpBatch struct {
	messages []ipv4.Message // all of them, whatever was read
	n, next  int
	err      error
}

func newUDPBatch(datagramSize int) *udpBatch {
	b := &udpBatch{messages: make([]ipv4.Message, udpBatchSize)}
	for i := range b.messages {
		b.messages[i].Buffers = [][]byte{make([]byte, datagramSize)}
		b.messages[i].OOB = make([]byte, 128)
	}
	return b
}

// udpPortSocket is the socket of one port.
type udpPortSocket struct {
	*net.UDPConn
	mark int // in the port of the addresses of its clients, 0 for the first
}

// udpPortsConn is one packet connection on several ports of an address. It
// answers a client from the port in its address (UDPPortsPeer), the only one a
// NAT or a firewall on the way lets through. QUIC takes it for a UDP socket: it
// reads batches with control messages and sends with segmentation offload.
type udpPortsConn struct {
	sockets      []udpPortSocket
	byMark       map[int]*net.UDPConn
	idle         chan *udpBatch // nil for one not made yet
	datagramSize int
	batches      chan *udpBatch
	closed       chan struct{}
	readers      sync.WaitGroup
	close        func() error
	deadline     *readDeadline

	reading sync.Mutex
	batch   *udpBatch // the rest of the last one, under reading
}

func listenUDPPorts(ctx context.Context, addr *net.UDPAddr, ports []net.Port, datagramSize int, sockopt *SocketConfig) (net.PacketConn, error) {
	c := &udpPortsConn{
		byMark:       make(map[int]*net.UDPConn, len(ports)),
		idle:         make(chan *udpBatch, udpBatches),
		datagramSize: datagramSize,
		batches:      make(chan *udpBatch),
		closed:       make(chan struct{}),
		deadline:     newReadDeadline(),
	}
	for range udpBatches {
		c.idle <- nil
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
		mark := 0
		if len(c.sockets) > 0 {
			mark = udpPortMark(net.Port(socket.LocalAddr().(*net.UDPAddr).Port)) // port 0 is any
		}
		c.sockets = append(c.sockets, udpPortSocket{socket, mark})
		c.byMark[mark] = socket
	}
	for i := range c.sockets {
		c.readers.Go(func() { c.read(c.sockets[i]) })
	}
	return c, nil
}

// read hands on what comes in on one socket. It takes a batch when there is
// something to read: most ports of a wide range are silent.
func (c *udpPortsConn) read(socket udpPortSocket) {
	raw, err := socket.SyscallConn()
	if err != nil {
		return
	}
	reader := ipv4.NewPacketConn(socket.UDPConn)
	for {
		if err := raw.Read(readable); err != nil {
			return // closed
		}
		if !c.receive(reader, socket.mark) {
			return
		}
	}
}

// receive hands on what there is to read, and reports whether the reader goes on.
func (c *udpPortsConn) receive(reader *ipv4.PacketConn, mark int) bool {
	var b *udpBatch
	select {
	case b = <-c.idle:
	case <-c.closed:
		return false
	}
	if b == nil {
		b = newUDPBatch(c.datagramSize)
	}
	b.next = 0
	b.n, b.err = reader.ReadBatch(b.messages, unix.MSG_DONTWAIT)
	switch {
	case goerrors.Is(b.err, unix.EAGAIN): // the datagram had a wrong checksum
		c.idle <- b
		return true
	case goerrors.Is(b.err, stdnet.ErrClosed):
		return false
	}
	for i := range b.messages[:max(b.n, 0)] {
		if client, ok := b.messages[i].Addr.(*net.UDPAddr); ok {
			client.Port |= mark
		}
	}
	select {
	case c.batches <- b:
		return true
	case <-c.closed:
		return false
	}
}

// readable leaves out an error without a datagram: a read may not take it away,
// and would be asked for again at once.
func readable(fd uintptr) bool {
	for {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err := unix.Poll(poll, 0)
		if err != unix.EINTR { // Go signals its own threads
			return err != nil || poll[0].Revents&unix.POLLIN != 0
		}
	}
}

// way returns the socket for an address and the address without its mark.
func (c *udpPortsConn) way(addr *net.UDPAddr) (*net.UDPConn, netip.AddrPort) {
	socket := c.byMark[udpPortMarkOf(addr.Port)]
	if socket == nil {
		socket = c.sockets[0].UDPConn
	}
	ip, _ := netip.AddrFromSlice(addr.IP)
	ip = ip.Unmap()
	if addr.Zone != "" {
		ip = ip.WithZone(addr.Zone)
	}
	return socket, netip.AddrPortFrom(ip, uint16(addr.Port))
}

// take calls use with what is read and not handed on yet, which it must not
// keep, and use returns how many messages it took.
func (c *udpPortsConn) take(use func([]ipv4.Message) int) error {
	c.reading.Lock()
	defer c.reading.Unlock()
	passed := c.deadline.wait()
	select { // before what is there, as with a socket
	case <-c.closed:
		return stdnet.ErrClosed
	case <-passed:
		return os.ErrDeadlineExceeded
	default:
	}
	if c.batch == nil {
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
		c.idle <- b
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
	socket, to := c.way(addr)
	return socket.WriteMsgUDPAddrPort(p, oob, to)
}

func (c *udpPortsConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, syscall.EINVAL
	}
	socket, to := c.way(udpAddr)
	return socket.WriteToUDPAddrPort(p, to)
}

func (c *udpPortsConn) Close() error { return c.close() }

func (c *udpPortsConn) closeAll() error {
	close(c.closed)
	err := c.each((*net.UDPConn).Close)
	c.readers.Wait()
	return err
}

func (c *udpPortsConn) each(f func(*net.UDPConn) error) error {
	var errs []error
	for _, socket := range c.sockets {
		errs = append(errs, f(socket.UDPConn))
	}
	return errors.Combine(errs...)
}

// LocalAddr returns the address with the first port (UDPPortsLocal).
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
