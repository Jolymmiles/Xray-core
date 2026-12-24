package inbound

import (
	"context"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type userByEmail struct {
	sync.Mutex
	cache        map[string]*protocol.MemoryUser
	defaultLevel uint32
}

func newUserByEmail(config *DefaultConfig) *userByEmail {
	return &userByEmail{
		cache:        make(map[string]*protocol.MemoryUser),
		defaultLevel: config.Level,
	}
}

func (v *userByEmail) addNoLock(u *protocol.MemoryUser) bool {
	email := strings.ToLower(u.Email)
	_, found := v.cache[email]
	if found {
		return false
	}
	v.cache[email] = u
	return true
}

func (v *userByEmail) Add(u *protocol.MemoryUser) bool {
	v.Lock()
	defer v.Unlock()

	return v.addNoLock(u)
}

func (v *userByEmail) GetOrGenerate(email string) (*protocol.MemoryUser, bool) {
	email = strings.ToLower(email)

	v.Lock()
	defer v.Unlock()

	user, found := v.cache[email]
	if !found {
		id := uuid.New()
		rawAccount := &vmess.Account{
			Id: id.String(),
		}
		account, err := rawAccount.AsAccount()
		common.Must(err)
		user = &protocol.MemoryUser{
			Level:   v.defaultLevel,
			Email:   email,
			Account: account,
		}
		v.cache[email] = user
	}
	return user, found
}

// GetByEmail implements proxy.UserLookup.
func (v *userByEmail) GetByEmail(email string) *protocol.MemoryUser {
	email = strings.ToLower(email)
	v.Lock()
	defer v.Unlock()
	return v.cache[email]
}

func (v *userByEmail) Remove(email string) bool {
	email = strings.ToLower(email)

	v.Lock()
	defer v.Unlock()

	if _, found := v.cache[email]; !found {
		return false
	}
	delete(v.cache, email)
	return true
}

// Handler is an inbound connection handler that handles messages in VMess protocol.
type Handler struct {
	policyManager  *policy.Instance
	clients        *vmess.TimedUserValidator
	usersByEmail   *userByEmail
	sessionHistory *encoding.SessionHistory
	userMu         sync.Mutex // serializes AddUser and RemoveUser
	connections    proxy.UserConnections
}

// New creates a new VMess inbound handler.
func New(ctx context.Context, config *Config) (*Handler, error) {
	instance := runtime.MustFromContext(ctx)
	handler := &Handler{
		policyManager:  instance.Policy,
		clients:        vmess.NewTimedUserValidator(ctx),
		usersByEmail:   newUserByEmail(config.GetDefaultValue()),
		sessionHistory: encoding.NewSessionHistory(),
	}

	for _, user := range config.User {
		mUser, err := user.ToMemoryUser()
		if err != nil {
			return nil, errors.New("failed to get VMess user").Base(err)
		}

		if err := handler.AddUser(ctx, mUser); err != nil {
			return nil, errors.New("failed to initiate user").Base(err)
		}
	}

	return handler, nil
}

// Close implements common.Closable.
func (h *Handler) Close() error {
	return errors.Combine(
		h.sessionHistory.Close(),
		common.Close(h.usersByEmail),
	)
}

// Network implements proxy.Inbound.Network().
func (*Handler) Network() []net.Network {
	return []net.Network{net.Network_TCP, net.Network_UNIX}
}

func (h *Handler) GetOrGenerateUser(email string) *protocol.MemoryUser {
	user, existing := h.usersByEmail.GetOrGenerate(email)
	if !existing {
		h.clients.Add(user)
	}
	return user
}

func (h *Handler) GetUser(ctx context.Context, email string) *protocol.MemoryUser {
	return h.usersByEmail.GetByEmail(email)
}

func (h *Handler) GetUsers(ctx context.Context) []*protocol.MemoryUser {
	return h.clients.GetUsers()
}

func (h *Handler) GetUsersCount(context.Context) int64 {
	return h.clients.GetCount()
}

func (h *Handler) AddUser(ctx context.Context, u *protocol.MemoryUser) error {
	h.userMu.Lock()
	defer h.userMu.Unlock()
	// Store a copy: connections are revoked by user pointer, and the caller
	// may add again a MemoryUser that an old connection authenticated.
	user := *u
	if len(user.Email) > 0 && !h.usersByEmail.Add(&user) {
		return errors.New("User ", user.Email, " already exists.")
	}
	return h.clients.Add(&user)
}

// RemoveUser implements proxy.UserManager.RemoveUser(). It closes the
// removed user's connections.
func (h *Handler) RemoveUser(ctx context.Context, email string) error {
	if email == "" {
		return errors.New("Email must not be empty.")
	}
	h.userMu.Lock()
	defer h.userMu.Unlock()
	u := h.usersByEmail.GetByEmail(email)
	if !h.usersByEmail.Remove(email) {
		return errors.New("User ", email, " not found.")
	}
	h.clients.Remove(email)
	h.connections.Revoke(u)
	return nil
}

// Process implements proxy.Inbound.Process().
func (h *Handler) Process(ctx context.Context, network net.Network, connection stat.Connection, dispatcher routing.Dispatcher) error {
	sessionPolicy := h.policyManager.ForLevel(0)
	if err := connection.SetReadDeadline(time.Now().Add(sessionPolicy.Timeouts.Handshake)); err != nil {
		return errors.New("unable to set read deadline").Base(err)
	}

	iConn := stat.TryUnwrapStatsConn(connection)
	_, isDrain := iConn.(*net.TCPConn)
	if !isDrain {
		_, isDrain = iConn.(*net.UnixConn)
	}

	reader := &buf.BufferedReader{Reader: buf.NewReader(connection)}
	svrSession := encoding.NewServerSession(h.clients, h.sessionHistory)
	request, err := svrSession.DecodeRequestHeader(reader, isDrain)
	if err != nil {
		if errors.Cause(err) != io.EOF {
			log.Record(&log.AccessMessage{
				From:   connection.RemoteAddr(),
				To:     "",
				Status: log.AccessRejected,
				Reason: err,
			})
			err = errors.New("invalid request from ", connection.RemoteAddr()).Base(err)
		}
		return err
	}

	if request.Command != protocol.RequestCommandMux {
		ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
			From:   connection.RemoteAddr(),
			To:     request.Destination(),
			Status: log.AccessAccepted,
			Reason: "",
			Email:  request.User.Email,
		})
	}

	errors.LogInfo(ctx, "received request for ", request.Destination())

	if err := connection.SetReadDeadline(time.Time{}); err != nil {
		errors.LogInfoInner(ctx, err, "unable to set back read deadline")
	}

	inbound := session.InboundFromContext(ctx)
	inbound.Name = "vmess"
	inbound.CanSpliceCopy = 3
	inbound.User = request.User

	ctx, tracked, err := h.connections.Track(ctx, h.usersByEmail, request.User, connection)
	if err != nil {
		return err
	}
	defer tracked.Release()

	bodyReader, err := svrSession.DecodeRequestBody(request, reader)
	if err != nil {
		return errors.New("failed to start decoding").Base(err)
	}
	writer := buf.NewBufferedWriter(buf.NewWriter(connection))
	response := &protocol.ResponseHeader{
		Command: h.generateCommand(ctx, request),
	}
	svrSession.EncodeResponseHeader(response, writer)
	bodyWriter, err := svrSession.EncodeResponseBody(request, writer)
	if err != nil {
		writer.Discard()
		return errors.New("failed to start decoding response").Base(err)
	}
	writer.SetFlushNext()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timeouts := h.policyManager.ForLevel(request.User.Level).Timeouts
	account := request.User.Account.(*vmess.MemoryAccount)
	downlink := &responseWriter{
		conn: connection, header: writer, body: bodyWriter,
		signal:     request.Option.Has(protocol.RequestOptionChunkStream) && !account.NoTerminationSignal,
		uplinkOnly: timeouts.UplinkOnly, endRequest: cancel, over: make(chan struct{}),
	}
	downlink.idle = newIdleTimer(timeouts.ConnectionIdle, downlink.cut)
	defer downlink.idle.stop()
	link := &buf.Link{
		Reader: &requestReader{Reader: bodyReader, idle: downlink.idle, downlinkOnly: timeouts.DownlinkOnly},
		Writer: downlink,
	}

	if request.Command == protocol.RequestCommandMux {
		worker := multiplex.NewServerWorkerWithPresence(ctx, dispatcher.DispatchLink, link, session.SnapshotPresenceOf(ctx, dispatcher), h.connections.Tracker(h.usersByEmail, request.User))
		<-worker.WaitClosed()
		downlink.wait(ctx)
		return worker.Err()
	}
	if err := dispatcher.DispatchLink(ctx, request.Destination(), link); err != nil {
		downlink.Interrupt()
		downlink.wait(ctx)
		return errors.New("failed to dispatch request").Base(err)
	}
	downlink.wait(ctx)
	return nil
}

// Stub command generator
func (h *Handler) generateCommand(ctx context.Context, request *protocol.RequestHeader) protocol.ResponseCommand {
	return nil
}
