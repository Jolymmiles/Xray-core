package dokodemo

import (
	"context"
	goerrors "errors"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	sync "sync"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func New(ctx context.Context, config *Config) (*DokodemoDoor, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	d := new(DokodemoDoor)
	return d, d.Init(config, instance.Policy, parent.StreamSettings.SocketSettings.GetMark())
}

type DokodemoDoor struct {
	policyManager  *policy.Instance
	config         *Config
	rewriteAddress net.Address
	rewritePort    net.Port
	portMap        map[string]string
	mark           int32
}

// Init initializes the DokodemoDoor instance with necessary parameters.
func (d *DokodemoDoor) Init(config *Config, pm *policy.Instance, mark int32) error {
	if len(config.AllowedNetworks) == 0 {
		return errors.New("no network specified")
	}
	d.config = config
	d.rewriteAddress = config.GetPredefinedAddress()
	d.rewritePort = net.Port(config.RewritePort)
	d.portMap = config.PortMap
	d.policyManager = pm
	d.mark = mark

	return nil
}

// Network implements proxy.Inbound.
func (d *DokodemoDoor) Network() []net.Network {
	if slices.Contains(d.config.AllowedNetworks, net.Network_TCP) {
		return append(d.config.AllowedNetworks, net.Network_UNIX)
	}
	return d.config.AllowedNetworks
}

func (d *DokodemoDoor) policy() policy.Session {
	config := d.config
	p := d.policyManager.ForLevel(config.UserLevel)
	return p
}

// Process implements proxy.Inbound.
func (d *DokodemoDoor) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	errors.LogDebug(ctx, "processing connection from: ", conn.RemoteAddr())
	inbound := session.InboundFromContext(ctx)
	// forward to TCP if from UNIX
	if network == net.Network_UNIX {
		network = net.Network_TCP
	}
	dest := net.Destination{
		Network: network,
		Address: d.rewriteAddress,
		Port:    d.rewritePort,
	}

	if !d.config.FollowRedirect {
		host, port, err := net.SplitHostPort(conn.LocalAddr().String())
		// UDP transports can report a synthetic local address. Prefer the
		// configured IP family and port, keeping the bound port for port 0.
		if network == net.Network_UDP {
			if addr := inbound.Gateway.Address; dest.Address == nil && addr != nil {
				switch addr.Family() {
				case net.AddressFamilyIPv4:
					dest.Address = net.LocalHostIP
				case net.AddressFamilyIPv6:
					dest.Address = net.LocalHostIPv6
				}
			}
			if inbound.Gateway.Port != 0 {
				port = inbound.Gateway.Port.String()
			}
		}
		if dest.Address == nil {
			switch {
			case err != nil:
				dest.Address = net.LocalHostDomain
			case strings.Contains(host, "."):
				dest.Address = net.LocalHostIP
			default:
				dest.Address = net.LocalHostIPv6
			}
		}
		if dest.Port == 0 && port != "" {
			dest.Port = net.Port(common.Must2(strconv.Atoi(port)))
		}
		if d.portMap != nil && d.portMap[port] != "" {
			h, p, _ := net.SplitHostPort(d.portMap[port])
			if len(h) > 0 {
				dest.Address = net.ParseAddress(h)
			}
			if len(p) > 0 {
				dest.Port = net.Port(common.Must2(strconv.Atoi(p)))
			}
		}
	}

	destinationOverridden := false
	if d.config.FollowRedirect {
		outbounds := session.OutboundsFromContext(ctx)
		if len(outbounds) > 0 {
			ob := outbounds[len(outbounds)-1]
			if ob.Target.IsValid() {
				dest = ob.Target
				destinationOverridden = true
			}
		}
		iConn := stat.TryUnwrapStatsConn(conn)
		if tlsConn, ok := iConn.(tls.Interface); ok && !destinationOverridden {
			if serverName := tlsConn.HandshakeContextServerName(ctx); serverName != "" {
				dest.Address = net.DomainAddress(serverName)
				destinationOverridden = true
				ctx = session.ContextWithMitmServerName(ctx, serverName)
			}
			if tlsConn.NegotiatedProtocol() != "h2" {
				ctx = session.ContextWithMitmAlpn11(ctx, true)
			}
		}
	}
	if !dest.IsValid() || dest.Address == nil {
		return errors.New("unable to get destination")
	}

	inbound.Name = "dokodemo-door"
	inbound.CanSpliceCopy = 1
	inbound.User = &protocol.MemoryUser{
		Level: d.config.UserLevel,
	}

	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   conn.RemoteAddr(),
		To:     dest,
		Status: log.AccessAccepted,
		Reason: "",
	})
	errors.LogInfo(ctx, "received request for ", conn.RemoteAddr())

	var reader buf.Reader
	if dest.Network == net.Network_TCP {
		reader = buf.NewReader(conn)
	} else {
		reader = buf.NewPacketReader(conn)
	}

	var writer buf.Writer
	if network == net.Network_TCP {
		writer = buf.NewWriter(conn)
	} else {
		// if we are in TPROXY mode, use linux's udp forging functionality
		if !destinationOverridden {
			writer = &buf.DatagramWriter{Writer: conn}
		} else {
			back := conn.RemoteAddr().(*net.UDPAddr)
			if !dest.Address.Family().IsIP() {
				if len(back.IP) == 4 {
					dest.Address = net.AnyIP
				} else {
					dest.Address = net.AnyIPv6
				}
			}
			addr := &net.UDPAddr{
				IP:   dest.Address.IP(),
				Port: int(dest.Port),
			}
			mark := int(d.mark)
			pConn, err := FakeUDP(addr, mark)
			if err != nil {
				return err
			}
			writer = NewPacketWriter(pConn, &dest, mark, back)
			defer writer.(*PacketWriter).Close() // close fake UDP conns
		}
	}

	if err := dispatcher.DispatchLink(
		ctx, dest, &buf.Link{
			Reader: reader,
			Writer: writer,
		},
	); err != nil {
		return errors.New("failed to dispatch request").Base(err)
	}
	return nil // Unlike Dispatch(), DispatchLink() will not return until the outbound finishes Process()
}

func NewPacketWriter(conn net.PacketConn, d *net.Destination, mark int, back *net.UDPAddr) buf.Writer {
	writer := &PacketWriter{
		conn:  conn,
		conns: make(map[netip.AddrPort]net.PacketConn),
		mark:  mark,
		back:  back,
	}
	if key, ok := packetWriterKey(*d); ok {
		writer.conns[key] = conn
	} else {
		writer.unkeyed = true
	}
	return writer
}

// PacketWriter sends each reply from a fake UDP socket bound to the reply's
// source. The sockets are keyed by address value: packet buffers keep reply
// addresses in their own types, which a net.Destination key would compare by
// pointer and retain past b.Release().
type PacketWriter struct {
	conn net.PacketConn
	// connsMu guards conns and closed: the link's last copy may still
	// write a reply when the outbound ends the link and Close runs
	// (docs/FORK.md). It is not held across a socket write.
	connsMu sync.Mutex
	closed  bool
	conns   map[netip.AddrPort]net.PacketConn
	mark    int
	back    *net.UDPAddr
	drops   net.DropLog
	// unkeyed is set when conn's destination is not an IP, so conns does not
	// hold conn and Close has to close it itself.
	unkeyed bool
}

// packetWriterKey returns the IP and port of an IP destination.
func packetWriterKey(destination net.Destination) (netip.AddrPort, bool) {
	ip, ok := net.AddressToNetIPAddr(destination.Address)
	if !ok && destination.Address != nil && destination.Address.Family().IsIP() {
		ip, ok = netip.AddrFromSlice(destination.Address.IP())
	}
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), destination.Port.Value()), true
}

func (w *PacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for {
		mb2, b := buf.SplitFirst(mb)
		mb = mb2
		if b == nil {
			break
		}
		var err error
		var key netip.AddrPort
		var isIP bool
		if b.UDP != nil && b.UDP.Address.Family().IsIP() {
			key, isIP = packetWriterKey(*b.UDP)
		}
		if isIP {
			conn, err := w.targetConn(key, b.UDP)
			if err != nil {
				b.Release()
				if goerrors.Is(err, io.ErrClosedPipe) {
					buf.ReleaseMulti(mb)
					return err
				}
				errors.LogInfo(context.Background(), err.Error())
				continue
			}
			_, err = conn.WriteTo(b.Bytes(), w.back)
			if net.IsMessageTooLong(err) {
				// an outbound hands a reply on whole, up to 65535 bytes
				w.logDrop(b.Len())
			} else if err != nil {
				errors.LogInfo(context.Background(), err.Error())
				w.dropConn(key, conn)
			}
			b.Release()
		} else {
			if w.isClosed() {
				b.Release()
				buf.ReleaseMulti(mb)
				return io.ErrClosedPipe
			}
			_, err = w.conn.WriteTo(b.Bytes(), w.back)
			if net.IsMessageTooLong(err) {
				w.logDrop(b.Len())
				err = nil
			}
			b.Release()
			if err != nil {
				buf.ReleaseMulti(mb)
				return err
			}
		}
	}
	return nil
}

func (w *PacketWriter) isClosed() bool {
	w.connsMu.Lock()
	defer w.connsMu.Unlock()
	return w.closed
}

// targetConn returns the socket that sends replies from key, creating it on
// the first one; after Close it returns io.ErrClosedPipe.
func (w *PacketWriter) targetConn(key netip.AddrPort, source *net.Destination) (net.PacketConn, error) {
	w.connsMu.Lock()
	defer w.connsMu.Unlock()
	if w.closed {
		return nil, io.ErrClosedPipe
	}
	if conn := w.conns[key]; conn != nil {
		return conn, nil
	}
	conn, err := FakeUDP(&net.UDPAddr{IP: source.Address.IP(), Port: int(source.Port)}, w.mark)
	if err != nil {
		return nil, err
	}
	w.conns[key] = conn
	return conn, nil
}

// dropConn closes a socket that failed, unless Close or another failure
// already took it out of the map: each socket is closed once.
func (w *PacketWriter) dropConn(key netip.AddrPort, conn net.PacketConn) {
	w.connsMu.Lock()
	owned := w.conns[key] == conn
	if owned {
		delete(w.conns, key)
	}
	w.connsMu.Unlock()
	if owned {
		conn.Close()
	}
}

// logDrop logs a reply of size bytes that the socket refused as too long.
func (w *PacketWriter) logDrop(size int32) {
	if w.drops.Due() {
		errors.LogDebug(context.Background(), "dropped a UDP reply of ", size, " bytes that the socket refuses as too long")
	}
}

func (w *PacketWriter) Close() error {
	w.connsMu.Lock()
	if w.closed {
		w.connsMu.Unlock()
		return nil
	}
	w.closed = true
	conns := w.conns
	w.conns = nil
	w.connsMu.Unlock()
	for _, conn := range conns {
		conn.Close()
	}
	if w.unkeyed && w.conn != nil {
		w.conn.Close()
	}
	return nil
}
