package multiplex

import (
	"context"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
)

// Client owns the logical stream pools.
type Client struct {
	config *vless.Multiplex
	tcp    *Pool
	udp    *Pool
}

func NewClient(ctx context.Context, config *vless.Multiplex, network string, open func(context.Context) (context.Context, *buf.Link, error)) *Client {
	c := &Client{config: config}
	pool := func(maxInnerConns, maxReuseTimes int32) *Pool {
		if network == "xdrive" {
			maxInnerConns = max(maxInnerConns, 128)
			maxReuseTimes = 65535
		} else if maxReuseTimes == 0 {
			// JSON applies this default too; a protobuf config or a
			// HandlerService call arrives without it (docs/FORK.md).
			maxReuseTimes = 1024
		}
		return NewPool(ctx, ClientStrategy{MaxInnerConns: uint32(maxInnerConns), MaxReuseTimes: uint32(maxReuseTimes)}, open)
	}
	if config.MaxInnerConns > 0 || network == "xdrive" {
		c.tcp = pool(config.MaxInnerConns, config.MaxReuseTimes)
	}
	if config.XudpMaxInnerConns > 0 {
		c.udp = pool(config.XudpMaxInnerConns, config.XudpMaxReuseTimes)
	}
	return c
}

func (c *Client) Dispatch(ctx context.Context, link *buf.Link) (bool, error) {
	if c == nil {
		return false, nil
	}
	pool := c.tcp
	outbounds := session.OutboundsFromContext(ctx)
	target := outbounds[len(outbounds)-1].Target
	if target.Network == net.Network_UDP && c.udp != nil {
		pool = c.udp
	}
	if pool == nil {
		return false, nil
	}
	if target.Network == net.Network_UDP && target.Port == 443 {
		switch c.config.GetXudpProxyUDP443() {
		case "reject", "":
			proxy.DropUDP(ctx, link.Reader)
			return true, errors.New("XUDP rejected UDP/443 traffic")
		case "skip":
			return false, nil
		}
	}
	return true, Dispatch(ctx, link, pool.Admit)
}

type deferredWriterClose struct{}

func (deferredWriterClose) Error() string          { return "defer link writer close" }
func (deferredWriterClose) DeferWriterClose() bool { return true }

// Dispatch runs a logical child. The caller owns the application endpoints.
func Dispatch(ctx context.Context, link *buf.Link, admit func(context.Context, *Session) error, finish ...func(context.Context)) error {
	s := NewSession(ctx, link)
	if err := admit(ctx, s); err != nil {
		return err
	}
	go fetchInput(ctx, s)
	callerDone := ctx.Done()
	if session.TimeoutOnlyFromContext(ctx) {
		callerDone = nil
	}
	select {
	case <-callerDone:
		s.Close()
	case <-s.WaitClosed():
	}
	// The session is sealed. Only a response write already in progress can
	// still hold the application writer.
	writingResponse := s.writingResponse.Load()
	if len(finish) != 0 {
		if writingResponse {
			go finish[0](s.parent.ctx)
		} else {
			// The application's side has the whole reply. The end of the
			// connection, which may be what ended the session, is no reason
			// to take it back (docs/FORK.md).
			finish[0](context.WithoutCancel(s.parent.ctx))
		}
	} else if writingResponse {
		return deferredWriterClose{}
	}
	return nil
}

// Pool serializes unpublished opening with cancelable admission.
type Pool struct {
	ctx      context.Context
	access   sync.Mutex
	opening  chan struct{}
	workers  []*ClientWorker
	strategy ClientStrategy
	open     func(context.Context) (context.Context, *buf.Link, error)
}

// NewPool borrows ctx; open must return a context derived from its input context.
func NewPool(ctx context.Context, strategy ClientStrategy, open func(context.Context) (context.Context, *buf.Link, error)) *Pool {
	return &Pool{ctx: ctx, strategy: strategy, open: open}
}

func (p *Pool) Admit(ctx context.Context, s *Session) error {
	p.access.Lock()
	for {
		if err := ctx.Err(); err != nil {
			p.access.Unlock()
			return err
		}
		if p.ctx.Err() != nil {
			p.access.Unlock()
			return io.ErrClosedPipe
		}
		for _, worker := range p.workers {
			if worker.TryAdmit(ctx, s) {
				p.access.Unlock()
				return nil
			}
		}
		if p.opening == nil {
			p.opening = make(chan struct{})
			break
		}
		wait := p.opening
		p.access.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.ctx.Done():
			return io.ErrClosedPipe
		case <-wait:
		}
		p.access.Lock()
	}
	p.access.Unlock()
	opening, cancel := context.WithCancel(p.ctx)
	stopCaller := context.AfterFunc(ctx, cancel)
	physicalCtx, physicalLink, err := p.open(opening)
	if !stopCaller() && err == nil {
		err = context.Canceled
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if p.ctx.Err() != nil {
		err = io.ErrClosedPipe
	}
	p.access.Lock()
	close(p.opening)
	p.opening = nil
	var worker *ClientWorker
	if err == nil {
		worker = NewClientWorker(physicalCtx, *physicalLink, p.strategy)
		if !worker.TryAdmit(ctx, s) {
			err = ctx.Err()
			if err == nil {
				err = errors.New("unable to admit multiplex child")
			}
		} else {
			p.workers = append(p.workers, worker)
		}
	}
	p.access.Unlock()
	if err != nil {
		cancel()
		if physicalLink != nil {
			common.Interrupt(physicalLink.Reader)
			common.Interrupt(physicalLink.Writer)
		}
		return err
	}
	// The end of the pool is no failure to read on after, as that of the
	// connection is: the sessions end with it.
	stopClose := context.AfterFunc(p.ctx, func() { worker.Close() })
	context.AfterFunc(worker.ctx, func() {
		p.access.Lock()
		p.workers = slices.DeleteFunc(p.workers, func(current *ClientWorker) bool { return current == worker })
		p.access.Unlock()
		// The connection ends with its context: a worker whose uplink failed
		// first reads what the server had sent (docs/FORK.md).
		<-worker.WaitClosed()
		stopClose()
		cancel()
	})
	return nil
}

type ClientStrategy struct {
	MaxInnerConns uint32
	MaxReuseTimes uint32
}

type ClientWorker struct {
	*carrier
	strategy ClientStrategy
}

func NewClientWorker(ctx context.Context, stream buf.Link, strategy ClientStrategy) *ClientWorker {
	c := &ClientWorker{carrier: newCarrier(ctx, stream, 16*time.Second, true), strategy: strategy}
	c.reuseLimit = strategy.MaxReuseTimes
	go c.run(ctx, nil)
	return c
}

func (c *ClientWorker) TotalConnections() uint32 {
	c.RLock()
	defer c.RUnlock()
	return uint32(c.count)
}

// writeFirstPayload sends the NEW frame with what the input has within
// 100 ms, also a last batch read with EOF, or alone when it has nothing, also
// when it ended (docs/FORK.md). After a first packet that the writer dropped,
// the next packet opens the session instead.
func writeFirstPayload(s *Session) error {
	err := buf.CopyFirstTimeout(s.input, s, time.Millisecond*100)
	if err != nil && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
		return err
	}
	if s.first && s.dropped == nil {
		return s.WriteMultiBuffer(nil)
	}
	return nil
}

func fetchInput(ctx context.Context, s *Session) {
	errors.LogInfo(ctx, "dispatching request to ", s.target)
	input := &lastRead{Reader: s.input}
	failure := "failed to write first payload"
	err := writeFirstPayload(s)
	if err == nil {
		failure = "failed to fetch all input"
		err = buf.Copy(input, s)
	}
	// A failed carrier refused the upload, not the application: the session
	// stays for the reply its server had sent, and shutdown ends it. A server
	// that never got the opening frame sent none.
	refused := err != nil && s.opened && !buf.IsReadError(err) && s.parent.Closed()
	if !refused || !s.dropInput(input.err) {
		s.CloseWithError(err)
	}
	// The session is dealt with before the report, which a log handler can
	// hold (docs/FORK.md).
	if err != nil {
		errors.LogInfoInner(ctx, err, failure)
	}
}

// TryAdmit publishes this prepared child without input or foreign cleanup.
func (m *ClientWorker) TryAdmit(ctx context.Context, s *Session) bool {
	m.Lock()
	defer m.Unlock()
	if ctx.Err() != nil || m.Closed() || m.count == 65535 ||
		(m.strategy.MaxInnerConns > 0 && m.active >= int(m.strategy.MaxInnerConns)) ||
		(m.strategy.MaxReuseTimes > 0 && uint32(m.count) >= m.strategy.MaxReuseTimes) {
		return false
	}
	s.parent, s.ID, s.phase, s.done = m.carrier, m.count+1, outputOpen, make(chan struct{})
	return m.admitLocked(s)
}
