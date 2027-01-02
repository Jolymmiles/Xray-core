package turn

import (
	"context"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/stun/v3"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	defaultTimeout  = 5 * time.Second
	defaultLifetime = 600 * time.Second
	defaultIdle     = 300 * time.Second

	minTimeout  = 500 * time.Millisecond
	maxTimeout  = 30 * time.Second
	minLifetime = time.Minute
	maxLifetime = time.Hour

	// lookupTimeout bounds the lookup of a peer's name if timeout, which is
	// that of the TURN server, is shorter.
	lookupTimeout = 10 * time.Second

	// stuckInterval is how often watch looks for a write that waits.
	stuckInterval = 30 * time.Second

	// allocateGrace is more than the last wait for an answer passes the timeout.
	allocateGrace = 4 * time.Second

	tickInterval = 2 * time.Second
	permLifetime = 300 * time.Second
	permRenew    = 60 * time.Second
	chanLifetime = 300 * time.Second
	chanRenew    = 60 * time.Second
	// chanReuse is how long after its chanLifetime a channel number stays
	// with its peer: the server's binding lasts 10 minutes, and 5 more must
	// pass before another peer gets the number (RFC 8656, section 12).
	chanReuse = 10 * time.Minute

	bindRetry = 30 * time.Second

	maxPermBatch = 8
	maxChanWork  = 4
	bindAfter    = 4
)

var (
	errClosed      = errors.New("turn: allocation closed")
	errTimeout     = errors.New("turn: request timeout")
	errTooBig      = errors.New("turn: packet too large")
	errFamily      = errors.New("turn: the relay does not reach peers of this address family")
	errShortPacket = errors.New("turn: short buffer")
)

type allocation struct {
	cfg    *Config
	ipv6   bool // the family of relayed and of the peers it reaches
	sock   xnet.PacketConn
	server net.Addr

	username string
	password string

	relayed *net.UDPAddr

	authMu    sync.Mutex
	realm     string
	nonce     string
	integrity stun.MessageIntegrity

	txMu sync.Mutex
	txs  map[[stun.TransactionIDSize]byte]chan *stun.Message

	peerMu   sync.Mutex
	peers    map[string]*peer
	numbers  map[string]*binding // by the key of the peer
	bindings map[uint16]*binding
	nextChan uint16

	refs        atomic.Int32
	idleAt      atomic.Int64
	lifetime    atomic.Int64
	nextRefresh atomic.Int64

	// writes has the writes that wait for the socket in its low half, and in
	// its high one how often one got through or none was left to wait.
	writes atomic.Uint64

	closed atomic.Bool
	done   chan struct{}
	cancel context.CancelFunc
	onStop func(*allocation)
}

type peer struct {
	a    *allocation
	addr *net.UDPAddr
	key  string

	mu        sync.Mutex
	conns     map[*conn]struct{}
	permUntil time.Time
	pending   *permRequest
	ch        uint16
	chUntil   time.Time
	binding   bool
	sent      int
	bindNext  time.Time
	lastUsed  time.Time
}

// binding is a channel number and the peer that has it. The server may have it
// bound until then, with or without the peer here: it refuses the peer another,
// and any other peer this one.
type binding struct {
	ch    uint16
	key   string // "" if the server has refused it, for being that of another
	until time.Time
	bound bool // the server has bound it to the peer, or may have
}

// permRequest is a CreatePermission in flight; err is set before done closes.
type permRequest struct {
	done chan struct{}
	err  error
}

// entryKey is what the conns that share an allocation have in common. A relayed
// address reaches peers of its own family only.
type entryKey struct {
	cfg  *Config
	ipv6 bool
}

type entry struct {
	entryKey
	mu       sync.Mutex
	alloc    *allocation
	building *build
	gone     bool // from entries
}

// build is an allocation on its way; err is set before done closes.
type build struct {
	done chan struct{}
	err  error
}

var entries sync.Map

func entryOf(cfg *Config, ipv6 bool) *entry {
	key := entryKey{cfg, ipv6}
	if v, ok := entries.Load(key); ok {
		return v.(*entry)
	}
	v, _ := entries.LoadOrStore(key, &entry{entryKey: key})
	return v.(*entry)
}

// acquire returns the shared allocation of cfg for peers of the family. What
// builds it belongs to none of the conns that wait for it, so that each can
// leave at the end of its ctx without ending the others. A conn that waited for
// an allocation that is gone again starts one build itself, and no more: that
// of a server or a path that drops each at once would go on for ever.
func acquire(ctx context.Context, cfg *Config, ipv6 bool, dialer *internet.MaskDialer) (*allocation, error) {
	started := false
	for {
		e := entryOf(cfg, ipv6)
		e.mu.Lock()
		if e.gone {
			e.mu.Unlock()
			continue
		}
		// Either may have ended while this waited for the lock.
		err := ctx.Err()
		if owner := dialer.Owner(); err == nil && owner != nil {
			err = owner.Err()
		}
		if err != nil {
			e.dropUnused()
			e.mu.Unlock()
			return nil, err
		}
		if a := e.alloc; a != nil && !a.closed.Load() {
			a.retain()
			e.mu.Unlock()
			return a, nil
		}
		b := e.building
		if b == nil {
			if started {
				e.dropUnused()
				e.mu.Unlock()
				return nil, errClosed
			}
			started = true
			b = &build{done: make(chan struct{})}
			e.building = b
			go e.build(detach(ctx), dialer, b)
		}
		e.mu.Unlock()
		select {
		case <-b.done:
			if b.err != nil {
				return nil, b.err
			}
			// The allocation may be gone again by now: start over.
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// detach returns ctx without its end and with a copy of the metadata that a
// dial reads. The conn of ctx may leave before the build ends, and its inbound
// then uses the addresses in them for another.
func detach(ctx context.Context) context.Context {
	detached := context.WithoutCancel(ctx)
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		own := *inbound
		for _, d := range []*xnet.Destination{&own.Source, &own.Local, &own.Gateway} {
			d.Address = xnet.OwnedAddress(d.Address)
		}
		detached = session.ContextWithInbound(detached, &own)
	}
	if outbounds := session.OutboundsFromContext(ctx); len(outbounds) > 0 {
		copies := make([]*session.Outbound, len(outbounds))
		for i, outbound := range outbounds {
			if outbound == nil {
				continue
			}
			own := *outbound
			for _, d := range []*xnet.Destination{&own.OriginalTarget, &own.Target, &own.RouteTarget} {
				d.Address = xnet.OwnedAddress(d.Address)
			}
			own.Gateway = xnet.OwnedAddress(own.Gateway)
			copies[i] = &own
		}
		detached = session.ContextWithOutbounds(detached, copies)
	}
	return detached
}

func (e *entry) build(ctx context.Context, dialer *internet.MaskDialer, b *build) {
	a, err := newAllocation(ctx, e, dialer)
	e.mu.Lock()
	e.building = nil
	b.err = err
	if err == nil && !a.closed.Load() {
		// It is idle until a conn retains it: all may have left.
		a.idleAt.Store(time.Now().Add(e.cfg.idleTime()).UnixNano())
		e.alloc = a
	}
	e.dropUnused()
	e.mu.Unlock()
	close(b.done)
}

// dropUnused removes an entry without an allocation, whose cfg, with its
// credentials, may be that of an outbound that is no more. e.mu is held.
func (e *entry) dropUnused() {
	if e.alloc == nil && e.building == nil && !e.gone {
		e.gone = true
		entries.CompareAndDelete(e.entryKey, e)
	}
}

func (e *entry) forget(a *allocation) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.alloc == a {
		e.alloc = nil
		e.dropUnused()
	}
}

// retire forgets a if it has been idle for long enough. acquire retains it
// under the same lock, so that no conn gets one that is about to stop.
func (e *entry) retire(a *allocation, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	at := a.idleAt.Load()
	if a.refs.Load() != 0 || at == 0 || now.UnixNano() < at {
		return false
	}
	if e.alloc == a {
		e.alloc = nil
		e.dropUnused()
	}
	return true
}

func newAllocation(ctx context.Context, e *entry, dialer *internet.MaskDialer) (*allocation, error) {
	if dialer == nil || dialer.DialUDP == nil {
		return nil, errors.New("turn: dialer does not support UDP")
	}
	owner := dialer.Owner()
	var lastErr error
	for _, entry := range e.cfg.GetServers() {
		if owner != nil && owner.Err() != nil {
			return nil, owner.Err()
		}
		addr, err := ParseServer(entry.GetServer())
		if err != nil {
			lastErr = err
			continue
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			lastErr = err
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			lastErr = err
			continue
		}
		allocCtx, cancel := xctx.ContextWithParents(ctx, owner)
		// The lookup of the server's name can wait without an end.
		limit := time.AfterFunc(max(e.cfg.dialTimeout(), lookupTimeout), cancel)
		sock, serverAddr, err := dialer.DialUDP(allocCtx, xnet.UDPDestination(xnet.ParseAddress(host), xnet.Port(port)))
		if !limit.Stop() && err == nil {
			err = errTimeout
		} else if err == nil && owner != nil {
			err = owner.Err()
		}
		if err != nil && sock != nil {
			_ = sock.Close()
		}
		if err != nil {
			cancel()
			lastErr = errors.New("turn: connect ", addr).Base(err)
			continue
		}
		if sock == nil || serverAddr == nil {
			cancel()
			if sock != nil {
				_ = sock.Close()
			}
			lastErr = errors.New("turn: unsupported dialer")
			continue
		}
		a := &allocation{
			cfg:      e.cfg,
			ipv6:     e.ipv6,
			sock:     sock,
			server:   serverAddr,
			username: entry.GetUsername(),
			password: entry.GetPassword(),
			txs:      make(map[[stun.TransactionIDSize]byte]chan *stun.Message),
			peers:    make(map[string]*peer),
			numbers:  make(map[string]*binding),
			bindings: make(map[uint16]*binding),
			nextChan: channelMin,
			done:     make(chan struct{}),
			cancel:   cancel,
			onStop:   e.forget,
		}
		a.lifetime.Store(int64(defaultLifetime))
		go a.watch(allocCtx)
		go a.readLoop()
		// allocate ends by itself unless a write to a link through another
		// outbound waits, which it can do without an end.
		limit = time.AfterFunc(a.timeout()+allocateGrace, a.stop)
		err = a.allocate()
		if err != nil && a.relayed != nil {
			a.deallocate()
		}
		if !limit.Stop() && err == nil {
			err = errTimeout
		}
		if err != nil {
			a.stop()
			lastErr = errors.New("turn: ", addr).Base(err)
			continue
		}
		go a.refreshLoop(e)
		go a.everyTick(a.maintain)
		go a.everyTick(a.renewChannel)
		return a, nil
	}
	if lastErr == nil {
		lastErr = errors.New("turn: no server configured")
	}
	return nil, lastErr
}

// watch stops a at the end of ctx, and if no write has got through since the
// tick before while one waits. A link through another outbound that takes no
// more data holds a write without an end, past the deadline and the Close of
// its conn, and with it whatever goes over the link.
func (a *allocation) watch(ctx context.Context) {
	ticker := time.NewTicker(stuckInterval)
	defer ticker.Stop()
	var before uint64
	for {
		select {
		case <-ctx.Done():
			a.stop()
			return
		case <-a.done:
			return
		case <-ticker.C:
			now := a.writes.Load()
			if uint32(before) > 0 && uint32(now) > 0 && now>>32 == before>>32 {
				a.stop()
				return
			}
			before = now
		}
	}
}

func (a *allocation) write(p []byte) error {
	a.writes.Add(1)
	_, err := a.sock.WriteTo(p, a.server)
	for {
		old := a.writes.Load()
		now := old - 1
		if err == nil || uint32(now) == 0 {
			now += 1 << 32
		}
		if a.writes.CompareAndSwap(old, now) {
			return err
		}
	}
}

func (a *allocation) timeout() time.Duration {
	return a.cfg.dialTimeout()
}

func (a *allocation) lifeTime() time.Duration {
	v := a.lifetime.Load()
	if v <= 0 {
		return defaultLifetime
	}
	return time.Duration(v)
}

func (a *allocation) requestedLifetime() time.Duration {
	v := a.cfg.GetLifetime()
	if v <= 0 {
		return defaultLifetime
	}
	return clamp(time.Duration(v)*time.Second, minLifetime, maxLifetime)
}

func (a *allocation) message(method stun.Method, attrs ...stun.Setter) (*stun.Message, error) {
	setters := make([]stun.Setter, 0, len(attrs)+7)
	setters = append(setters, stun.TransactionID, stun.NewType(method, stun.ClassRequest))
	setters = append(setters, attrs...)
	a.authMu.Lock()
	integ, realm, nonce := a.integrity, a.realm, a.nonce
	a.authMu.Unlock()
	if len(integ) > 0 && realm != "" && nonce != "" {
		setters = append(setters, stun.NewUsername(a.username), stun.NewRealm(realm), stun.NewNonce(nonce), integ)
	}
	setters = append(setters, stun.Fingerprint)
	return stun.Build(setters...)
}

func (a *allocation) roundTrip(m *stun.Message, timeout time.Duration) (*stun.Message, error) {
	txid := m.TransactionID
	ch := make(chan *stun.Message, 1)
	a.txMu.Lock()
	a.txs[txid] = ch
	a.txMu.Unlock()
	defer func() {
		a.txMu.Lock()
		delete(a.txs, txid)
		a.txMu.Unlock()
	}()
	end := time.Now().Add(timeout)
	rto := 400 * time.Millisecond
	for {
		if err := a.write(m.Raw); err != nil {
			return nil, err
		}
		timer := time.NewTimer(rto)
		select {
		case resp := <-ch:
			timer.Stop()
			return resp, nil
		case <-a.done:
			timer.Stop()
			return nil, errClosed
		case <-timer.C:
			if !time.Now().Before(end) {
				return nil, errTimeout
			}
			if rto < 2*time.Second {
				rto *= 2
			}
		}
	}
}

func (a *allocation) call(method stun.Method, timeout time.Duration, attrs ...stun.Setter) (*stun.Message, error) {
	m, err := a.message(method, attrs...)
	if err != nil {
		return nil, err
	}
	return a.roundTrip(m, timeout)
}

func (a *allocation) callAuth(method stun.Method, attrs ...stun.Setter) (*stun.Message, error) {
	resp, err := a.call(method, a.timeout(), attrs...)
	if err != nil {
		return nil, err
	}
	if resp.Type.Class != stun.ClassErrorResponse {
		return resp, nil
	}
	if code, _ := errorCode(resp); code == stun.CodeStaleNonce {
		if err := a.authorize(resp); err != nil {
			return nil, err
		}
		return a.call(method, a.timeout(), attrs...)
	}
	return resp, nil
}

func (a *allocation) authorize(m *stun.Message) error {
	var realm stun.Realm
	_ = realm.GetFrom(m)
	var nonce stun.Nonce
	if err := nonce.GetFrom(m); err != nil {
		return errors.New("turn: nonce missing").Base(err)
	}
	a.authMu.Lock()
	defer a.authMu.Unlock()
	if len(realm) > 0 {
		a.realm = realm.String()
	}
	if a.realm == "" {
		return errors.New("turn: realm missing")
	}
	a.nonce = nonce.String()
	a.integrity = stun.NewLongTermIntegrity(a.username, a.realm, a.password)
	return nil
}

func (a *allocation) allocate() error {
	deadline := time.Now().Add(a.timeout())
	remain := func() time.Duration {
		d := time.Until(deadline)
		if d < 200*time.Millisecond {
			return 200 * time.Millisecond
		}
		return d
	}
	attrs := []stun.Setter{requestedTransport(), lifetimeAttr(uint32(a.requestedLifetime() / time.Second))}
	if a.ipv6 {
		attrs = append(attrs, requestedIPv6())
	}
	for attempt := 0; attempt < 3; attempt++ {
		resp, err := a.call(stun.MethodAllocate, remain(), attrs...)
		if err != nil {
			return err
		}
		if resp.Type.Class == stun.ClassErrorResponse {
			code, _ := errorCode(resp)
			if code != stun.CodeUnauthorized && code != stun.CodeStaleNonce {
				return responseError("allocate", resp)
			}
			if err := a.authorize(resp); err != nil {
				return err
			}
			continue
		}
		relayed, ok := parseRelayed(resp)
		if !ok {
			return errors.New("turn: relayed address missing")
		}
		a.relayed = relayed
		if isIPv6(relayed.IP) != a.ipv6 {
			return errFamily
		}
		life := defaultLifetime
		if secs, ok := parseLifetime(resp); ok && secs > 0 {
			life = time.Duration(secs) * time.Second
		}
		a.lifetime.Store(int64(clamp(life, minLifetime, maxLifetime)))
		a.nextRefresh.Store(time.Now().Add(a.lifeTime() * 2 / 3).UnixNano())
		return nil
	}
	return errors.New("turn: authentication failed")
}

func (a *allocation) refresh() error {
	resp, err := a.callAuth(stun.MethodRefresh, lifetimeAttr(uint32(a.lifeTime()/time.Second)))
	if err != nil {
		return err
	}
	if resp.Type.Class != stun.ClassSuccessResponse {
		return responseError("refresh", resp)
	}
	if secs, ok := parseLifetime(resp); ok && secs > 0 {
		a.lifetime.Store(int64(clamp(time.Duration(secs)*time.Second, minLifetime, maxLifetime)))
	}
	a.nextRefresh.Store(time.Now().Add(a.lifeTime() * 2 / 3).UnixNano())
	return nil
}

func (a *allocation) deallocate() {
	m, err := a.message(stun.MethodRefresh, lifetimeAttr(0))
	if err != nil {
		return
	}
	_ = a.write(m.Raw)
}

func (a *allocation) permission(addrs ...*net.UDPAddr) error {
	if len(addrs) == 0 {
		return nil
	}
	attrs := make([]stun.Setter, 0, len(addrs))
	for _, addr := range addrs {
		attrs = append(attrs, peerAttr(addr.IP, addr.Port))
	}
	resp, err := a.callAuth(stun.MethodCreatePermission, attrs...)
	if err != nil {
		return err
	}
	if resp.Type.Class != stun.ClassSuccessResponse {
		return responseError("create permission", resp)
	}
	return nil
}

func (a *allocation) refreshPerms(peers []*peer) {
	addrs := make([]*net.UDPAddr, 0, len(peers))
	for _, p := range peers {
		addrs = append(addrs, p.addr)
	}
	err := a.permission(addrs...)
	if err == nil {
		for _, p := range peers {
			p.mu.Lock()
			p.permUntil = time.Now().Add(permLifetime)
			p.mu.Unlock()
		}
		return
	}
	for _, p := range peers {
		if a.permission(p.addr) == nil {
			p.mu.Lock()
			p.permUntil = time.Now().Add(permLifetime)
			p.mu.Unlock()
			continue
		}
		p.mu.Lock()
		p.permUntil = time.Now()
		p.mu.Unlock()
	}
}

// refusedError is the server's answer to a bind it did not do. A bind that
// failed otherwise may have been done.
type refusedError struct{ error }

func (a *allocation) bindChannel(p *peer, ch uint16) error {
	resp, err := a.callAuth(stun.MethodChannelBind, channelAttr(ch), peerAttr(p.addr.IP, p.addr.Port))
	if err != nil {
		return err
	}
	if resp.Type.Class != stun.ClassSuccessResponse {
		return &refusedError{responseError("channel bind", resp)}
	}
	return nil
}

func (a *allocation) peerFor(addr *net.UDPAddr) *peer {
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	return a.peerLocked(addr)
}

func (a *allocation) peerLocked(addr *net.UDPAddr) *peer {
	key := addr.String()
	if p, ok := a.peers[key]; ok {
		return p
	}
	// The caller's address may lie in a pooled buffer that the next datagram
	// reuses (docs/FORK.md); the peer outlives it.
	own := &net.UDPAddr{IP: slices.Clone(addr.IP), Port: addr.Port, Zone: addr.Zone}
	p := &peer{a: a, addr: own, key: key, conns: make(map[*conn]struct{}), lastUsed: time.Now()}
	a.peers[key] = p
	return p
}

// join returns the peer of addr with c among its conns. Both happen under
// peerMu, as evict's check does, so that no peer is evicted in between.
func (a *allocation) join(addr *net.UDPAddr, c *conn) *peer {
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	p := a.peerLocked(addr)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.conns[c] = struct{}{}
	p.lastUsed = time.Now()
	return p
}

// takeChannel returns a channel number for the peer of key: its own if it has
// one, also from before it was evicted, else a new one or, when those are used
// up, one that the server has for nobody any more. peerMu is held.
func (a *allocation) takeChannel(key string) (uint16, bool) {
	if b := a.numbers[key]; b != nil {
		return b.ch, true
	}
	now := time.Now()
	b := &binding{key: key, until: now.Add(chanLifetime + chanReuse)}
	if a.nextChan <= channelMax {
		b.ch = a.nextChan
		a.nextChan++
	} else {
		for ch, old := range a.bindings {
			if !now.Before(old.until) && !a.uses(old) {
				b.ch = ch
				delete(a.numbers, old.key)
				break
			}
		}
		if b.ch == 0 {
			return 0, false
		}
	}
	a.numbers[key], a.bindings[b.ch] = b, b
	return b.ch, true
}

// uses reports whether the peer of b is here and has its channel or asks for
// it. peerMu is held, and with it no one else holds the locks of two peers.
func (a *allocation) uses(b *binding) bool {
	p := a.peers[b.key]
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ch == b.ch || p.binding
}

// bindingEnded notes what a ChannelBind for p has come to.
func (a *allocation) bindingEnded(p *peer, ch uint16, err error) {
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.binding = false
	if err == nil {
		p.ch, p.chUntil = ch, now.Add(chanLifetime)
	} else {
		p.bindNext = now.Add(bindRetry)
	}
	b := a.bindings[ch]
	if _, refused := err.(*refusedError); refused {
		if b.bound {
			return // by an earlier one, for as long as that says
		}
		delete(a.numbers, b.key)
		b.key = ""
	} else {
		b.bound = true // if only the answer was lost, the server uses it already
	}
	b.until = now.Add(chanLifetime + chanReuse)
}

func (a *allocation) send(p *peer, payload []byte, closed, expired <-chan struct{}) (int, error) {
	if a.closed.Load() {
		return 0, errClosed
	}
	if len(payload) == 0 {
		return 0, nil
	}
	if len(payload) > maxPacketSize {
		return 0, errTooBig
	}
	now := time.Now()
	p.mu.Lock()
	p.lastUsed = now
	p.sent++
	sent := p.sent
	ch, chUntil := p.ch, p.chUntil
	p.mu.Unlock()
	if ch != 0 && now.Before(chUntil) {
		// The server still has the channel after a write that failed here.
		if err := a.writeChannel(ch, payload); err == nil {
			return len(payload), nil
		}
	}
	if err := a.ensurePermission(p, closed, expired); err != nil {
		return 0, err
	}
	if sent >= bindAfter {
		a.bindAsync(p)
	}
	m, err := stun.Build(
		stun.TransactionID,
		stun.NewType(stun.MethodSend, stun.ClassIndication),
		dataAttr(payload),
		peerAttr(p.addr.IP, p.addr.Port),
		stun.Fingerprint,
	)
	if err != nil {
		return 0, err
	}
	if err := a.write(m.Raw); err != nil {
		return 0, err
	}
	return len(payload), nil
}

// ensurePermission waits until the server lets p's packets through, at most
// until the conn is closed or its deadline expired. The request goes on past
// that, for the next packet and the other conns of the peer.
func (a *allocation) ensurePermission(p *peer, closed, expired <-chan struct{}) error {
	now := time.Now()
	p.mu.Lock()
	if !p.permUntil.IsZero() && now.Add(permRenew).Before(p.permUntil) {
		p.mu.Unlock()
		return nil
	}
	req := p.pending
	if req == nil {
		req = &permRequest{done: make(chan struct{})}
		p.pending = req
		go func() {
			err := a.permission(p.addr)
			p.mu.Lock()
			if err == nil {
				p.permUntil = time.Now().Add(permLifetime)
			}
			p.pending = nil
			req.err = err
			close(req.done)
			p.mu.Unlock()
		}()
	}
	p.mu.Unlock()
	select {
	case <-req.done:
		return req.err
	case <-closed:
		return errClosed
	case <-expired:
		return errWriteTimeout
	case <-a.done:
		return errClosed
	}
}

func (a *allocation) writeChannel(ch uint16, payload []byte) error {
	return a.write(encodeChannel(ch, payload))
}

// wantsChannel reports whether it is time to ask for a channel. mu is held.
func (p *peer) wantsChannel() bool {
	return !p.binding && p.ch == 0 && !time.Now().Before(p.bindNext)
}

func (a *allocation) bindAsync(p *peer) {
	if a.cfg.GetDisableChannelBind() {
		return
	}
	p.mu.Lock()
	wants := p.wantsChannel()
	p.mu.Unlock()
	if !wants {
		return
	}
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if a.peers[p.key] != p || !p.wantsChannel() {
		return // evicted while its conn wrote, or another has asked
	}
	ch, ok := a.takeChannel(p.key)
	if !ok {
		p.bindNext = time.Now().Add(bindRetry)
		return
	}
	p.binding = true
	go func() { a.bindingEnded(p, ch, a.bindChannel(p, ch)) }()
}

func (a *allocation) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, from, err := a.sock.ReadFrom(buf)
		if err != nil {
			a.stop()
			return
		}
		if n <= 0 || !a.fromServer(from) {
			continue
		}
		pkt := buf[:n]
		switch {
		case stun.IsMessage(pkt):
			m := &stun.Message{Raw: append([]byte(nil), pkt...)}
			if err := m.Decode(); err != nil {
				continue
			}
			a.handleMessage(m)
		case isChannelData(pkt):
			a.handleChannel(pkt)
		}
	}
}

// fromServer reports whether a packet came from the TURN server: the socket is
// not connected, and others can send to it. A dialer that cannot tell the
// server's address, as one through another outbound, gives an unspecified one,
// and its conn reads that peer only.
func (a *allocation) fromServer(from net.Addr) bool {
	server, ok := a.server.(*net.UDPAddr)
	if !ok || server.IP.IsUnspecified() {
		return true
	}
	addr, ok := from.(*net.UDPAddr)
	return ok && addr.Port == server.Port && addr.IP.Equal(server.IP)
}

func (a *allocation) handleMessage(m *stun.Message) {
	switch m.Type.Class {
	case stun.ClassSuccessResponse, stun.ClassErrorResponse:
		a.txMu.Lock()
		ch := a.txs[m.TransactionID]
		a.txMu.Unlock()
		if ch != nil {
			select {
			case ch <- m:
			default:
			}
		}
	case stun.ClassIndication:
		if m.Type.Method == stun.MethodData {
			a.handleData(m)
		}
	}
}

func (a *allocation) handleData(m *stun.Message) {
	p, ok := parsePeer(m)
	if !ok {
		return
	}
	data, err := m.Get(stun.AttrData)
	if err != nil {
		return
	}
	a.deliver(p, data)
}

func (a *allocation) handleChannel(pkt []byte) {
	ch, payload, ok := parseChannel(pkt)
	if !ok {
		return
	}
	a.peerMu.Lock()
	var p *peer
	if b := a.bindings[ch]; b != nil {
		p = a.peers[b.key]
	}
	a.peerMu.Unlock()
	if p != nil {
		p.deliver(payload)
	}
}

func (a *allocation) deliver(addr *net.UDPAddr, payload []byte) {
	a.peerMu.Lock()
	p := a.peers[addr.String()]
	a.peerMu.Unlock()
	if p != nil {
		p.deliver(payload)
	}
}

func (p *peer) deliver(payload []byte) {
	p.mu.Lock()
	conns := make([]*conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.lastUsed = time.Now()
	p.mu.Unlock()
	if len(conns) == 0 {
		return
	}
	for _, c := range conns {
		c.push(p.addr, payload)
	}
}

func (a *allocation) snapshot() []*peer {
	a.peerMu.Lock()
	ps := make([]*peer, 0, len(a.peers))
	for _, p := range a.peers {
		ps = append(ps, p)
	}
	a.peerMu.Unlock()
	return ps
}

// evict removes a peer without conns; one that a conn has joined since it was
// picked stays, and one with a channel bind in flight. Its channel number stays
// with its key.
func (a *allocation) evict(p *peer) {
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.conns) == 0 && !p.binding {
		delete(a.peers, p.key)
	}
}

func (a *allocation) refreshLoop(e *entry) {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	fails := 0
	for {
		select {
		case <-a.done:
			return
		case <-ticker.C:
		}
		now := time.Now()
		if now.UnixNano() >= a.nextRefresh.Load() {
			if err := a.refresh(); err != nil {
				fails++
				if fails >= 3 {
					a.stop()
					return
				}
				a.nextRefresh.Store(now.Add(tickInterval).UnixNano())
				continue
			}
			fails = 0
			continue
		}
		if e.retire(a, now) {
			a.deallocate()
			a.stop()
			return
		}
	}
}

// everyTick calls task, which waits for the server's answers, until the
// allocation ends. Each task has a loop of its own: one that gets no answers
// can take longer than the lifetimes leave for the others.
func (a *allocation) everyTick(task func(now time.Time)) {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.done:
			return
		case <-ticker.C:
			task(time.Now())
		}
	}
}

// maintain evicts idle peers and renews the permissions of the others.
func (a *allocation) maintain(now time.Time) {
	var permPeers, evict []*peer
	idle := a.cfg.idleTime()
	for _, p := range a.snapshot() {
		p.mu.Lock()
		active := len(p.conns) > 0
		lastUsed := p.lastUsed
		needPerm := active && (p.permUntil.IsZero() || now.Add(permRenew).After(p.permUntil)) && p.pending == nil
		idleOut := !active && now.Sub(lastUsed) > idle
		p.mu.Unlock()
		if needPerm {
			permPeers = append(permPeers, p)
		}
		if idleOut {
			evict = append(evict, p)
		}
	}
	for _, p := range evict {
		a.evict(p)
	}
	if len(permPeers) > maxPermBatch {
		permPeers = permPeers[:maxPermBatch]
	}
	if len(permPeers) > 0 {
		a.refreshPerms(permPeers)
	}
}

// renewChannel renews one channel that is about to end.
func (a *allocation) renewChannel(now time.Time) {
	for _, p := range a.snapshot() {
		p.mu.Lock()
		ch := p.ch
		renew := len(p.conns) > 0 && ch != 0 && now.Add(chanRenew).After(p.chUntil) && !now.Before(p.bindNext)
		p.binding = p.binding || renew // evict spares it
		p.mu.Unlock()
		if renew {
			a.bindingEnded(p, ch, a.bindChannel(p, ch))
			return
		}
	}
}

func (a *allocation) retain() {
	a.refs.Add(1)
	a.idleAt.Store(0)
}

func (a *allocation) release() {
	if a.refs.Add(-1) > 0 {
		return
	}
	a.idleAt.Store(time.Now().Add(a.cfg.idleTime()).UnixNano())
}

func (a *allocation) stop() {
	if !a.closed.CompareAndSwap(false, true) {
		return
	}
	close(a.done)
	if a.cancel != nil {
		a.cancel()
	}
	_ = a.sock.Close()
	if a.onStop != nil {
		a.onStop(a)
	}
}

func clamp(d, low, high time.Duration) time.Duration {
	if d < low {
		return low
	}
	if d > high {
		return high
	}
	return d
}

func (c *Config) dialTimeout() time.Duration {
	d := time.Duration(c.GetTimeout()) * time.Millisecond
	if d <= 0 {
		return defaultTimeout
	}
	return clamp(d, minTimeout, maxTimeout)
}

func (c *Config) idleTime() time.Duration {
	d := time.Duration(c.GetIdle()) * time.Second
	if d <= 0 {
		return defaultIdle
	}
	return clamp(d, time.Second, maxLifetime)
}
