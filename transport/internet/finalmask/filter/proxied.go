package filter

import (
	"context"
	stdnet "net"
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// headerReads bounds the connections whose PROXY header a listener waits for
// at once. A peer can stay silent until the header times out; a listener with
// this many of them accepts no more until one is done.
const headerReads = 1024

// proxiedListener filters connections by the source that a PROXY header names.
// The header is the first thing a connection sends, so each one waits for its
// own header, and not in Accept, which all connections of the listener share.
type proxiedListener struct {
	net.Listener
	filter   *filter
	slots    chan struct{}
	accepted chan accepted // unbuffered: a connection is the caller's or ours
	done     chan struct{}
	wg       sync.WaitGroup
	close    func() error

	mu      sync.Mutex
	reading map[net.Conn]struct{} // nil once closed
}

type accepted struct {
	conn net.Conn
	err  error
}

func newProxiedListener(inner net.Listener, f *filter, limit int) *proxiedListener {
	l := &proxiedListener{
		Listener: inner,
		filter:   f,
		slots:    make(chan struct{}, limit),
		accepted: make(chan accepted),
		done:     make(chan struct{}),
		reading:  make(map[net.Conn]struct{}),
	}
	l.close = sync.OnceValue(l.shutdown)
	l.wg.Go(l.run)
	return l
}

func (l *proxiedListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, stdnet.ErrClosed
	default:
	}
	select {
	case <-l.done:
		return nil, stdnet.ErrClosed
	case next := <-l.accepted:
		return next.conn, next.err
	}
}

// Close closes the connections that Accept has not returned as well.
func (l *proxiedListener) Close() error { return l.close() }

func (l *proxiedListener) shutdown() error {
	close(l.done)
	err := l.Listener.Close()
	l.mu.Lock()
	reading := l.reading
	l.reading = nil
	l.mu.Unlock()
	for conn := range reading {
		_ = conn.Close()
	}
	l.wg.Wait()
	return err
}

func (l *proxiedListener) run() {
	for {
		select {
		case l.slots <- struct{}{}:
		case <-l.done:
			return
		}
		conn, err := l.Listener.Accept()
		if err != nil {
			<-l.slots
			if !l.hand(accepted{err: err}) {
				return
			}
			continue
		}
		l.wg.Go(func() {
			defer func() { <-l.slots }()
			valid, owned := l.readHeader(conn)
			if owned && (!valid || l.filter.rejects(conn.RemoteAddr()) || !l.hand(accepted{conn: conn})) {
				_ = conn.Close()
			}
		})
	}
}

// hand gives next to Accept and reports false if the listener closed first.
func (l *proxiedListener) hand(next accepted) bool {
	select {
	case l.accepted <- next:
		return true
	case <-l.done:
		return false
	}
}

// readHeader waits for the PROXY header of conn and reports whether it is
// valid. Without a valid one the address of conn is that of the reverse proxy,
// which says nothing about the source. conn is not owned any more if Close
// closed it meanwhile.
func (l *proxiedListener) readHeader(conn net.Conn) (valid, owned bool) {
	l.mu.Lock()
	if l.reading == nil {
		l.mu.Unlock()
		return false, true
	}
	l.reading[conn] = struct{}{}
	l.mu.Unlock()
	valid = net.HasProxyHeader(conn)
	l.mu.Lock()
	_, owned = l.reading[conn]
	delete(l.reading, conn)
	l.mu.Unlock()
	if owned && !valid {
		errors.LogDebug(context.Background(), "[filter] closed a connection without a valid PROXY header")
	}
	return valid, owned
}
