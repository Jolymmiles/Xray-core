package hysteria

import (
	"context"
	goerrors "errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type Server struct {
	config        *ServerConfig
	validator     *account.Validator
	policyManager *policy.Instance
	sessionPolicy policy.Session
}

var anonymousHysteriaUser = new(protocol.MemoryUser)

func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	streamSettings := parent.StreamSettings
	if _, ok := streamSettings.ProtocolSettings.(*hysteria.Config); !ok {
		return nil, errors.New("not hysteria transport")
	}

	validator := account.NewValidator(ctx)
	for _, user := range config.Users {
		u, err := user.ToMemoryUser()
		if err != nil {
			return nil, errors.New("failed to get hysteria user").Base(err)
		}

		if err := validator.Add(u); err != nil {
			return nil, errors.New("failed to add user").Base(err)
		}
	}
	validator.Warmup()

	return &Server{
		config:        config,
		validator:     validator,
		policyManager: instance.Policy,
		sessionPolicy: instance.Policy.ForLevel(0),
	}, nil
}

func (s *Server) ListenerContext(ctx context.Context) context.Context {
	return hysteria.ContextWithValidator(ctx, s.validator)
}

func (s *Server) AddUser(ctx context.Context, user *protocol.MemoryUser) error {
	return s.validator.Add(user)
}

func (s *Server) RemoveUser(ctx context.Context, email string) error {
	return s.validator.DelByEmail(email)
}

func (s *Server) GetUser(ctx context.Context, email string) *protocol.MemoryUser {
	return s.validator.GetByEmail(email)
}

func (s *Server) GetUsers(ctx context.Context) []*protocol.MemoryUser {
	return s.validator.GetAll()
}

func (s *Server) GetUsersCount(context.Context) int64 {
	return s.validator.GetCount()
}

func (s *Server) Network() []net.Network {
	return []net.Network{net.Network_TCP}
}

func (s *Server) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	inbound := session.InboundFromContext(ctx)
	inbound.Name = "hysteria"
	inbound.CanSpliceCopy = 3
	inbound.User = anonymousHysteriaUser

	iConn := stat.TryUnwrapStatsConn(conn)

	if user := hysteria.UserFromContext(ctx); user != nil {
		inbound.User = user
		a := user.Account.(*account.MemoryAccount)
		inbound.VlessRoute = a.VR
		var cancel context.CancelFunc
		ctx, cancel = c.ContextWithParents(ctx, a.Ctx)
		defer cancel()
	}

	if _, ok := iConn.(*hysteria.InterConn); ok {
		// The link outlives Process: mux workers and task.Run goroutines keep
		// using it after DispatchLink returns, so it is owned by the session.
		reader := &UDPReader{reader: conn}
		b, packetDestination, err := reader.readBufferPacket()
		if err != nil {
			return err
		}
		reader.firstBuf = b
		writer := &UDPWriter{writer: conn, addr: reader.serverPacketAddress(packetDestination)}
		return dispatcher.DispatchLink(ctx, reader.serverPacketDestination(packetDestination), &buf.Link{
			Reader: reader,
			Writer: writer,
		})
	} else {
		sessionPolicy := s.policyForLevel(inbound.User.Level)

		common.Must(conn.SetReadDeadline(time.Now().Add(sessionPolicy.Timeouts.Handshake)))
		dest, err := readServerDestination(conn)
		if err != nil {
			log.Record(&log.AccessMessage{
				From:   conn.RemoteAddr(),
				To:     "",
				Status: log.AccessRejected,
				Reason: err,
			})
			return errors.New("failed to create request from: ", conn.RemoteAddr()).Base(err)
		}
		common.Must(conn.SetReadDeadline(time.Time{}))

		from, to := net.FormatAccessEndpointsFromAddr(conn.RemoteAddr(), dest)
		ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
			FromString: from,
			ToString:   to,
			Status:     log.AccessAccepted,
			Email:      inbound.User.Email,
		})
		if log.ShouldLog(log.Severity_Info) {
			errors.LogInfo(ctx, "tunnelling request to ", dest)
		}

		if err := writeTCPResponseOK(conn); err != nil {
			return errors.New("failed to write response").Base(err)
		}

		// Like the UDP link, these stay reachable after Process returns.
		return dispatcher.DispatchLink(ctx, dest, &buf.Link{
			Reader: newServerStreamReader(conn, iConn),
			Writer: newServerStreamWriter(conn),
		})
	}
}

// streamBlockSize is what the reader of a TCP outbound hands on at once: eight
// buffers. A stream is written in blocks of it.
const streamBlockSize = 64 << 10

// uploadBlockSize is what is read of a stream at most. A block stays in buffers
// while the target takes it, and more than this was not measurably faster.
const uploadBlockSize = 32 << 10

var streamBlockPool = sync.Pool{New: func() any { return new([streamBlockSize]byte) }}

type peeker interface {
	Peek(p []byte) (int, error)
}

// serverStreamReader is the link reader of a Hysteria TCP stream. Each read of
// a QUIC stream takes its lock and may announce new credit, so it reads a block
// at once and copies it into buffers.
type serverStreamReader struct {
	conn   net.Conn
	stream peeker
	first  [1]byte
}

// newServerStreamReader reads from conn, which may count what passes through
// stream below it.
func newServerStreamReader(conn, stream net.Conn) buf.Reader {
	if stream, ok := stream.(peeker); ok {
		return &serverStreamReader{conn: conn, stream: stream}
	}
	return buf.NewReader(conn)
}

func (r *serverStreamReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	// Wait without a block: a stream can stay silent for hours. A deadline that
	// passed may be gone when Read looks. How the stream ended Read has to see
	// itself, or QUIC keeps the stream.
	if _, err := r.stream.Peek(r.first[:]); goerrors.Is(err, os.ErrDeadlineExceeded) {
		return nil, err
	}
	block := streamBlockPool.Get().(*[streamBlockSize]byte)
	defer streamBlockPool.Put(block)
	n, err := r.conn.Read(block[:uploadBlockSize])
	if n == 0 {
		return nil, err
	}
	return buf.MergeBytes(make(buf.MultiBuffer, 0, (n+buf.Size-1)/buf.Size), block[:n]), err
}

// Interrupt implements common.Interruptible.
func (r *serverStreamReader) Interrupt() {
	common.Interrupt(r.conn)
}

// serverStreamWriter is the link writer of a Hysteria TCP stream. Mux.Cool
// session handlers write their frames through it from separate goroutines, so
// it serializes whole MultiBuffers to keep frames of concurrent sessions from
// interleaving on the stream.
type serverStreamWriter struct {
	sync.Mutex
	writer buf.Writer
	conn   stat.Connection
}

func newServerStreamWriter(conn stat.Connection) *serverStreamWriter {
	return &serverStreamWriter{writer: buf.NewWriter(conn), conn: conn}
}

// WriteMultiBuffer implements buf.Writer. A write to a QUIC stream waits until
// its data is in packets, so several buffers go to the stream as one.
func (w *serverStreamWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.Lock()
	defer w.Unlock()
	if len(mb) < 2 {
		return w.writer.WriteMultiBuffer(mb)
	}
	joined := streamBlockPool.Get().(*[streamBlockSize]byte)
	defer streamBlockPool.Put(joined)
	for !mb.IsEmpty() {
		var n int
		mb, n = buf.SplitBytes(mb, joined[:])
		if _, err := w.conn.Write(joined[:n]); err != nil {
			buf.ReleaseMulti(mb)
			return err
		}
	}
	buf.ReleaseMulti(mb)
	return nil
}

// readServerDestination reads a TCP request. The parsing storage goes back to
// its pool here, not when the connection ends hours later, so the destination
// is a copy.
func readServerDestination(conn net.Conn) (net.Destination, error) {
	request, err := readServerTCPRequest(conn)
	if err != nil {
		return net.Destination{}, err
	}
	defer releaseServerTCPRequest(request)
	dest := request.destination
	if dest.Address.Family().IsDomain() {
		dest.Address = net.DomainAddress(strings.Clone(dest.Address.Domain()))
	} else {
		dest.Address = net.IPAddress(dest.Address.IP())
	}
	return dest, nil
}

func (s *Server) policyForLevel(level uint32) policy.Session {
	if level == 0 {
		return s.sessionPolicy
	}
	return s.policyManager.ForLevel(level)
}

func parseServerTCPDestination(address string) (net.Destination, error) {
	if len(address) > 0 && address[0] != '[' {
		colon := strings.LastIndexByte(address, ':')
		if colon >= 0 && strings.IndexByte(address[:colon], ':') < 0 {
			if port, ok := parseServerPort(address[colon+1:]); ok {
				parsedAddress := net.AnyIP
				if colon > 0 {
					host := address[:colon]
					if first := host[0]; first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z' {
						parsedAddress = net.DomainAddress(host)
					} else {
						parsedAddress = net.ParseAddress(host)
					}
				}
				return net.TCPDestination(parsedAddress, port), nil
			}
		}
	}
	host, portString, err := net.SplitHostPort(address)
	if err != nil {
		return net.Destination{}, err
	}
	parsedAddress := net.AnyIP
	if host != "" {
		parsedAddress = net.ParseAddress(host)
	}
	var port net.Port
	if portString != "" {
		port, err = net.PortFromString(portString)
		if err != nil {
			return net.Destination{}, err
		}
	}
	return net.TCPDestination(parsedAddress, port), nil
}

func parseServerPort(port string) (net.Port, bool) {
	if len(port) == 0 {
		return 0, true
	}
	if len(port) == 1 {
		digit := port[0] - '0'
		if digit <= 9 {
			return net.Port(digit), true
		}
		return 0, false
	}
	if len(port) == 2 {
		tens, ones := port[0]-'0', port[1]-'0'
		if tens <= 9 && ones <= 9 {
			return net.Port(tens)*10 + net.Port(ones), true
		}
		return 0, false
	}
	if len(port) == 3 {
		hundreds, tens, ones := port[0]-'0', port[1]-'0', port[2]-'0'
		if hundreds <= 9 && tens <= 9 && ones <= 9 {
			return net.Port(hundreds)*100 + net.Port(tens)*10 + net.Port(ones), true
		}
		return 0, false
	}
	if len(port) == 4 {
		thousands, hundreds := port[0]-'0', port[1]-'0'
		tens, ones := port[2]-'0', port[3]-'0'
		if thousands <= 9 && hundreds <= 9 && tens <= 9 && ones <= 9 {
			return net.Port(thousands)*1000 + net.Port(hundreds)*100 + net.Port(tens)*10 + net.Port(ones), true
		}
		return 0, false
	}
	if len(port) == 5 {
		tenThousands, thousands := port[0]-'0', port[1]-'0'
		hundreds, tens, ones := port[2]-'0', port[3]-'0', port[4]-'0'
		if tenThousands <= 9 && thousands <= 9 && hundreds <= 9 && tens <= 9 && ones <= 9 {
			value := uint32(tenThousands)*10000 + uint32(thousands)*1000 + uint32(hundreds)*100 + uint32(tens)*10 + uint32(ones)
			if value <= 65535 {
				return net.Port(value), true
			}
		}
		return 0, false
	}
	value := 0
	for index := range len(port) {
		digit := port[index]
		if digit < '0' || digit > '9' {
			return 0, false
		}
		value = value*10 + int(digit-'0')
		if value > 65535 {
			return 0, false
		}
	}
	return net.Port(value), true
}
