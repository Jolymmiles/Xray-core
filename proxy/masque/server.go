package masque

import (
	"context"
	go_errors "errors"
	"io"
	stdnet "net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	xtun "github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet/masque"
	"github.com/xtls/xray-core/transport/internet/masque/connectip"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	authenticateHeader = `Basic realm="masque", charset="UTF-8"`
	tunnelQueueSize    = 512
)

type Server struct {
	validator  *validator
	dispatcher routing.Dispatcher
	ctx        context.Context
	tag        string
	sniffing   session.SniffingRequest
	mtu        int

	dev   tun.Device
	pools []*addressPool
	local []netip.Addr

	mu      sync.RWMutex
	tunnels map[netip.Addr]*serverTunnel
	closed  bool
	started bool
}

type serverTunnel struct {
	conn   stat.Connection
	ipConn *connectip.Conn
	user   *protocol.MemoryUser
	addrs  []netip.Addr
	queue  chan *buf.Buffer
	done   chan struct{}

	mu    sync.Mutex
	conns map[net.Conn]struct{}

	// beats is in how many times of beat something has come from the client, up to tunnelBeats, beatAt when the last of
	// them began
	beats  atomic.Int32
	beatAt time.Time
	// roundTrip returns how long a round trip to the client takes, 0 if that is not known
	roundTrip func() time.Duration
}

func newServerTunnel(conn stat.Connection, user *protocol.MemoryUser) *serverTunnel {
	return &serverTunnel{
		conn:  conn,
		user:  user,
		queue: make(chan *buf.Buffer, tunnelQueueSize),
		done:  make(chan struct{}),
		conns: make(map[net.Conn]struct{}),
	}
}

func (t *serverTunnel) send(b *buf.Buffer) bool {
	select {
	case <-t.done:
		return false
	default:
	}
	select {
	case t.queue <- b:
		// close may have run after the done check above. Whoever sees done
		// closed releases what is queued, so no packet outlives the tunnel.
		select {
		case <-t.done:
			t.drain()
		default:
		}
		return true
	default:
		return false
	}
}

// drain releases packets left in the queue of a closed tunnel.
func (t *serverTunnel) drain() {
	for {
		select {
		case b := <-t.queue:
			b.Release()
		default:
			return
		}
	}
}

func (t *serverTunnel) track(conn net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns == nil {
		return false
	}
	t.conns[conn] = struct{}{}
	return true
}

func (t *serverTunnel) untrack(conn net.Conn) {
	t.mu.Lock()
	delete(t.conns, conn)
	t.mu.Unlock()
}

func (t *serverTunnel) close() {
	t.mu.Lock()
	conns := t.conns
	if conns != nil {
		t.conns = nil
		close(t.done)
	}
	t.mu.Unlock()
	for conn := range conns {
		conn.Close()
	}
	// Process may return before it starts the writer, so close releases the
	// queue itself; the writer and late senders drain whatever follows.
	t.drain()
}

func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	streamSettings := parent.StreamSettings
	if _, ok := streamSettings.ProtocolSettings.(*masque.Config); !ok {
		return nil, errors.New("not masque transport")
	}
	if tls.ConfigFromStreamSettings(streamSettings) == nil {
		return nil, errors.New(`MASQUE requires "security": "tls"`)
	}

	users := newValidator()
	for _, user := range config.Users {
		u, err := user.ToMemoryUser()
		if err != nil {
			return nil, errors.New("failed to get MASQUE user").Base(err)
		}
		if err := users.add(ctx, u); err != nil {
			return nil, errors.New("failed to add user").Base(err)
		}
	}

	var pools []*addressPool
	var local []netip.Addr
	for _, s := range config.Address {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, errors.New("invalid address ", s).Base(err)
		}
		if slices.ContainsFunc(local, func(addr netip.Addr) bool { return addr.Is4() == prefix.Addr().Is4() }) {
			return nil, errors.New("only one address per IP family is supported")
		}
		pool, err := newAddressPool(prefix)
		if err != nil {
			return nil, err
		}
		pools = append(pools, pool)
		local = append(local, prefix.Addr())
	}
	if len(pools) == 0 {
		return nil, errors.New("no address to assign")
	}

	mtu := int(config.Mtu)
	if mtu == 0 {
		mtu = masque.MinPacketSize
	}
	s := &Server{
		validator:  users,
		tag:        parent.Tag,
		sniffing:   parent.SniffingRequest,
		dispatcher: instance.Dispatcher,
		ctx:        ctx,
		mtu:        mtu,
		pools:      pools,
		local:      local,
		tunnels:    make(map[netip.Addr]*serverTunnel),
	}
	dev, _, err := wireguard.CreateNetTUNReceiving(ctx, local, nil, mtu, s.receive, s)
	if err != nil {
		return nil, err
	}
	s.dev = dev
	return s, nil
}

// firstPacketSize is what fits a QUIC packet of 1200 bytes with the longest connection ID, as a multiple of 16. A
// connection over HTTP/3 starts with little more than that and finds out whether larger ones arrive. A client that has a
// larger one to send before that drops it, and what it answers its own system then may be that 1280 bytes fit, so the
// first request of a tunnel waited for more than three seconds
const firstPacketSize = 1152

// A client on quic-go tries a larger packet when it has something to send and the last try was five round trips ago. It
// takes one try until 1280 bytes fit, and three if the first is lost, which are 18 round trips. There are nine beats of
// tunnelBeatTrips between the first and the last of tunnelBeats, and time for one more loss. A client can take a round
// trip for 25 ms longer than the server does, by what an acknowledgement waits, which tunnelBeatMore leaves time for
const (
	tunnelBeats       = 10
	tunnelBeatTrips   = 3
	tunnelBeatMore    = 50 * time.Millisecond
	tunnelBeatUnknown = time.Second
)

// beat is how long the packets of the client count as one
func (t *serverTunnel) beat() time.Duration {
	if t.roundTrip != nil {
		if roundTrip := t.roundTrip(); roundTrip > 0 {
			return tunnelBeatTrips*roundTrip + tunnelBeatMore
		}
	}
	return tunnelBeatUnknown
}

// heard is called for every packet of the client
func (t *serverTunnel) heard() {
	if t.beats.Load() >= tunnelBeats {
		return
	}
	if now := time.Now(); now.Sub(t.beatAt) >= t.beat() {
		t.beatAt = now
		t.beats.Add(1)
	}
}

// receive returns in how large a packet a client is asked to put a segment of TCP
func (s *Server) receive(addr netip.Addr) int {
	if t := s.lookup(addr); t != nil && t.beats.Load() >= tunnelBeats {
		return s.mtu
	}
	return firstPacketSize
}

func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.closed {
		return nil
	}
	s.started = true
	go s.readFromStack()
	return nil
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	var tunnels []*serverTunnel
	for _, t := range s.tunnels {
		if !slices.Contains(tunnels, t) {
			tunnels = append(tunnels, t)
		}
	}
	s.mu.Unlock()
	for _, t := range tunnels {
		t.conn.Close()
	}
	return s.dev.Close()
}

func (s *Server) AddUser(ctx context.Context, user *protocol.MemoryUser) error {
	return s.validator.add(s.ctx, user)
}

func (s *Server) RemoveUser(ctx context.Context, email string) error {
	user, err := s.validator.delByEmail(email)
	if err != nil {
		return err
	}
	s.mu.RLock()
	var conns []stat.Connection
	for _, t := range s.tunnels {
		if t.user == user && !slices.Contains(conns, t.conn) {
			conns = append(conns, t.conn)
		}
	}
	s.mu.RUnlock()
	for _, conn := range conns {
		conn.Close()
	}
	return nil
}

func (s *Server) GetUser(ctx context.Context, email string) *protocol.MemoryUser {
	return s.validator.getByEmail(email)
}

func (s *Server) GetUsers(ctx context.Context) []*protocol.MemoryUser {
	return s.validator.getAll()
}

func (s *Server) GetUsersCount(context.Context) int64 {
	return s.validator.count()
}

func (s *Server) Network() []net.Network {
	return []net.Network{net.Network_TCP}
}

func (s *Server) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	sconn, ok := stat.TryUnwrapStatsConn(conn).(*masque.ServerConn)
	if !ok {
		return errors.New("not a MASQUE connection")
	}
	inbound := session.InboundFromContext(ctx)
	inbound.Name = "masque"
	inbound.CanSpliceCopy = 3

	name, pass, _ := sconn.Request().BasicAuth()
	user := s.validator.get(name, pass)
	if user == nil {
		sconn.Reject(http.StatusUnauthorized, http.Header{"WWW-Authenticate": {authenticateHeader}})
		log.Record(&log.AccessMessage{
			From:   conn.RemoteAddr(),
			To:     "",
			Status: log.AccessRejected,
			Reason: errors.New("invalid credentials"),
		})
		return errors.New("MASQUE: authentication failed for ", name)
	}
	inbound.User = user

	t := newServerTunnel(conn, user)
	for _, pool := range s.pools {
		if addr, ok := pool.allocate(); ok {
			t.addrs = append(t.addrs, addr)
		}
	}
	defer s.release(t)
	if len(t.addrs) == 0 {
		sconn.Reject(http.StatusServiceUnavailable, nil)
		return errors.New("MASQUE: no address left to assign")
	}

	ipConn, err := sconn.Accept()
	if err != nil {
		return errors.New("MASQUE: failed to accept the tunnel").Base(err)
	}
	t.ipConn = ipConn
	t.roundTrip = sconn.RoundTrip
	if sconn.Request().ProtoMajor != 3 {
		// a stream takes packets of any size
		t.beats.Store(tunnelBeats)
	}
	if !s.register(t) {
		return errors.New("MASQUE: server closed")
	}
	if !s.validator.contains(user) {
		return errors.New("MASQUE: user ", name, " was removed")
	}
	go s.writeToTunnel(t)

	prefixes := make([]netip.Prefix, len(t.addrs))
	for i, addr := range t.addrs {
		prefixes[i] = netip.PrefixFrom(addr, addr.BitLen())
	}
	if err := ipConn.AssignAddresses(prefixes); err != nil {
		return err
	}
	if err := ipConn.AdvertiseRoute(fullRoutes(t.addrs)); err != nil {
		return err
	}
	go serveAddressRequests(ctx, t)

	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   conn.RemoteAddr(),
		To:     "",
		Status: log.AccessAccepted,
		Email:  user.Email,
	})
	errors.LogInfo(ctx, "MASQUE: tunnel from ", inbound.Source, " assigned ", t.addrs)
	return s.readFromTunnel(t)
}

func fullRoutes(addrs []netip.Addr) []connectip.IPRoute {
	var routes []connectip.IPRoute
	if slices.ContainsFunc(addrs, netip.Addr.Is4) {
		routes = append(routes, connectip.IPRoute{StartIP: netip.IPv4Unspecified(), EndIP: netip.AddrFrom4([4]byte{255, 255, 255, 255})})
	}
	if slices.ContainsFunc(addrs, netip.Addr.Is6) {
		routes = append(routes, connectip.IPRoute{StartIP: netip.IPv6Unspecified(), EndIP: netip.AddrFrom16([16]byte{0: 0xff, 1: 0xff, 2: 0xff, 3: 0xff, 4: 0xff, 5: 0xff, 6: 0xff, 7: 0xff, 8: 0xff, 9: 0xff, 10: 0xff, 11: 0xff, 12: 0xff, 13: 0xff, 14: 0xff, 15: 0xff})})
	}
	return routes
}

func serveAddressRequests(ctx context.Context, t *serverTunnel) {
	for {
		req, err := t.ipConn.ReceiveAddressRequest(ctx)
		if err != nil {
			return
		}
		assigned := make([]netip.Prefix, len(req.Prefixes))
		used := make(map[netip.Addr]bool)
		for i, requested := range req.Prefixes {
			for _, addr := range t.addrs {
				if addr.Is4() == requested.Addr().Is4() && !used[addr] {
					used[addr] = true
					assigned[i] = netip.PrefixFrom(addr, addr.BitLen())
					break
				}
			}
		}
		var additional []netip.Prefix
		for _, addr := range t.addrs {
			if !used[addr] {
				additional = append(additional, netip.PrefixFrom(addr, addr.BitLen()))
			}
		}
		if err := req.Respond(assigned, additional); err != nil {
			return
		}
	}
}

func (s *Server) register(t *serverTunnel) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	for _, addr := range t.addrs {
		s.tunnels[addr] = t
	}
	return true
}

func (s *Server) release(t *serverTunnel) {
	s.mu.Lock()
	for _, addr := range t.addrs {
		if s.tunnels[addr] == t {
			delete(s.tunnels, addr)
		}
	}
	s.mu.Unlock()
	t.close()
	for _, addr := range t.addrs {
		for _, pool := range s.pools {
			if pool.prefix.Contains(addr) {
				pool.release(addr)
			}
		}
	}
}

func (s *Server) lookup(addr netip.Addr) *serverTunnel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tunnels[addr]
}

func (s *Server) inPool(addr netip.Addr) bool {
	return slices.ContainsFunc(s.pools, func(pool *addressPool) bool { return pool.prefix.Contains(addr) })
}

func (s *Server) readFromTunnel(t *serverTunnel) error {
	b := make([]byte, 1<<16)
	for {
		n, err := t.conn.Read(b)
		if err != nil {
			if go_errors.Is(err, io.ErrShortBuffer) {
				continue
			}
			if go_errors.Is(err, stdnet.ErrClosed) || go_errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		t.heard()
		dst, ok := packetDestination(b[:n])
		if !ok || dst.IsLinkLocalUnicast() || dst.IsMulticast() {
			continue
		}
		if other := s.lookup(dst); other != nil {
			if other != t {
				packet := buf.NewWithSize(int32(n))
				packet.Write(b[:n])
				if !other.send(packet) {
					packet.Release()
				}
			}
			continue
		}
		if s.inPool(dst) && !slices.Contains(s.local, dst) {
			continue
		}
		s.dev.Write([][]byte{b[:n]}, 0)
	}
}

func (s *Server) readFromStack() {
	sizes := []int{0}
	var b *buf.Buffer
	for {
		if b == nil {
			b = buf.NewWithSize(int32(s.mtu))
		}
		b.Clear()
		if _, err := s.dev.Read([][]byte{b.Extend(int32(s.mtu))}, sizes, 0); err != nil {
			b.Release()
			return
		}
		b.Resize(0, int32(sizes[0]))
		dst, ok := packetDestination(b.Bytes())
		if !ok {
			continue
		}
		if t := s.lookup(dst); t != nil && t.send(b) {
			b = nil
		}
	}
}

func (s *Server) writeToTunnel(t *serverTunnel) {
	for {
		select {
		case b := <-t.queue:
			_, err := t.conn.Write(b.Bytes())
			b.Release()
			if ptb, ok := go_errors.AsType[*masque.PacketTooBigError](err); ok {
				s.dev.Write([][]byte{ptb.ICMP}, 0)
			}
		case <-t.done:
			t.drain()
			return
		}
	}
}

func packetDestination(packet []byte) (netip.Addr, bool) {
	if len(packet) == 0 {
		return netip.Addr{}, false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) >= 20 {
			return netip.AddrFrom4([4]byte(packet[16:20])), true
		}
	case 6:
		if len(packet) >= 40 {
			return netip.AddrFrom16([16]byte(packet[24:40])), true
		}
	}
	return netip.Addr{}, false
}

// HandleConnection implements tun.ConnectionHandler
func (s *Server) HandleConnection(conn net.Conn, dest net.Destination) {
	defer conn.Close()
	source := net.DestinationFromAddr(conn.RemoteAddr())
	addr, _ := netip.AddrFromSlice(source.Address.IP())
	t := s.lookup(addr.Unmap())
	if t == nil || !t.track(conn) {
		errors.LogInfo(s.ctx, "MASQUE: no tunnel for ", source, " to ", dest)
		return
	}
	defer t.untrack(conn)

	ctx, cancel := context.WithCancel(t.user.Account.(*MemoryAccount).Ctx)
	defer cancel()
	ctx = c.ContextWithID(ctx, session.NewID())
	inbound := session.Inbound{
		Name:          "masque",
		Tag:           s.tag,
		CanSpliceCopy: 3,
		Source:        source,
		User:          t.user,
	}
	ctx = session.ContextWithInbound(ctx, &inbound)
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: s.sniffing,
	})
	ctx = session.SubContextFromMuxInbound(ctx)
	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   source,
		To:     dest,
		Status: log.AccessAccepted,
		Email:  t.user.Email,
	})
	errors.LogInfo(ctx, "processing from ", source, " to ", dest)

	writer := buf.NewWriter(conn)
	if dest.Network == net.Network_TCP {
		writer = &xtun.TCPWriter{Writer: writer}
	}
	link := &buf.Link{
		Reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn)},
		Writer: writer,
	}
	if err := s.dispatcher.DispatchLink(ctx, dest, link); err != nil {
		errors.LogError(ctx, errors.New("connection closed").Base(err))
	}
}
