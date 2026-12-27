package internet

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/net"
)

type listenPortsKey struct{}

// ContextWithListenPorts tells a transport with ListensOnPorts all the ports
// its listener is for. The one it is called with is the first of them.
func ContextWithListenPorts(ctx context.Context, ports []net.Port) context.Context {
	return context.WithValue(ctx, listenPortsKey{}, ports)
}

// ListenPortsFromContext returns the ports of ContextWithListenPorts, or none.
func ListenPortsFromContext(ctx context.Context) []net.Port {
	ports, _ := ctx.Value(listenPortsKey{}).([]net.Port)
	return ports
}

// WithListenPorts returns the masks for a listener on several ports of one
// address, whose ListenUDP gives one connection for all of them. CanListenPorts
// must hold.
func (fm FinalMask) WithListenPorts(ports []net.Port) FinalMask {
	fm.baseListenUDP = func(ctx context.Context, addr net.Addr) (net.PacketConn, error) {
		return listenUDPPorts(ctx, addr.(*net.UDPAddr), ports, fm.SocketSettings)
	}
	return fm
}

// The connection of WithListenPorts notes in the zone of a client's address
// which port the datagram came to, "@" and the port after the zone proper, and
// sends what goes to that address from there. So whoever keeps the address of a
// client keeps the way to it: QUIC takes over the address of a packet that it
// has decrypted, and nobody else can turn the answers to another port. The
// first port is not noted in an address without a zone.
const udpPortMark = '@'

// UDPPortsPeer returns the address of a client without the note of the port it
// came to, for whoever shows it or compares it.
func UDPPortsPeer(addr net.Addr) net.Addr {
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		if mark := strings.LastIndexByte(udpAddr.Zone, udpPortMark); mark >= 0 {
			peer := *udpAddr
			peer.Zone = udpAddr.Zone[:mark]
			return &peer
		}
	}
	return addr
}

// readDeadline is a deadline a select can wait for, as of net.Pipe.
type readDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	passed chan struct{}
}

func newReadDeadline() *readDeadline {
	return &readDeadline{passed: make(chan struct{})}
}

func (d *readDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil // what has fired and waits for mu is of no more use
	}
	select {
	case <-d.passed:
		d.passed = make(chan struct{})
	default:
	}
	if t.IsZero() {
		return
	}
	left := time.Until(t)
	if left <= 0 {
		close(d.passed)
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(left, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.timer == timer {
			d.timer = nil
			close(d.passed)
		}
	})
	d.timer = timer
}

func (d *readDeadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.passed
}
