package internet

import (
	"context"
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

// readDeadline is a deadline a select can wait for, as of net.Pipe.
type readDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	passed chan struct{}
}

func (d *readDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	select {
	case <-d.passed:
		d.passed = nil
	default:
	}
	if d.passed == nil {
		d.passed = make(chan struct{})
	}
	if t.IsZero() {
		return
	}
	passed := d.passed
	if left := time.Until(t); left > 0 {
		d.timer = time.AfterFunc(left, func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.passed == passed {
				d.pass()
			}
		})
		return
	}
	d.pass()
}

// pass must run once for a channel, under mu.
func (d *readDeadline) pass() {
	select {
	case <-d.passed:
	default:
		close(d.passed)
	}
}

func (d *readDeadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.passed == nil {
		d.passed = make(chan struct{})
	}
	return d.passed
}
