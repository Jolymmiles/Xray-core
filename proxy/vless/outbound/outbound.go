package outbound

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"encoding/base64"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxymanConfig "github.com/xtls/xray-core/app/proxyman"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vless/reverse"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// Handler is an outbound connection handler for VLess protocol.
type Handler struct {
	parent        *proxyman.Handler
	server        *protocol.ServerSpec
	policyManager *policy.Instance
	encryption    *encryption.ClientInstance
	closeReverse  func()
	reverse       bool // set before the reverse starts, which runs process
	ctx           context.Context
	stop          context.CancelFunc
	multiplex     *multiplex.Client

	testpre   uint32
	initpre   sync.Once
	preConns  chan *ConnExpire
	preCtx    context.Context
	preCancel context.CancelFunc
}

type ConnExpire struct {
	Conn   stat.Connection
	Expire time.Time
}

func shouldUseTestpre(brutal bool, testpre uint32, reverse bool) bool {
	return testpre > 0 && !reverse && !brutal
}

// New creates a new VLess outbound handler.
func New(ctx context.Context, config *Config) (*Handler, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	streamSettings := parent.StreamSettings
	if config.Vnext == nil {
		return nil, errors.New(`no vnext found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Vnext)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	a := server.User.Account.(*vless.MemoryAccount)
	if config.Multiplex != nil {
		if err := config.Multiplex.ValidateConfig(); err != nil {
			return nil, err
		}
	}
	network := ""
	if streamSettings != nil {
		network = streamSettings.ProtocolName
	}
	// XDRIVE multiplexes every client connection, also when a protobuf config
	// or a HandlerService call names no multiplex (docs/FORK.md).
	xdrivePool := network == "xdrive" && a.Reverse == nil
	if xdrivePool && config.Multiplex.GetXudpProxyUDP443() == "skip" {
		return nil, errors.New(`the xdrive transport does not support "xudpProxyUDP443":"skip"`)
	}

	handler := &Handler{
		parent:        parent,
		server:        server,
		policyManager: instance.Policy,
	}

	handler.ctx, handler.stop = context.WithCancel(ctx)

	if a.Encryption != "" && a.Encryption != "none" {
		s := strings.Split(a.Encryption, ".")
		var nfsPKeysBytes [][]byte
		for _, r := range s {
			b, _ := base64.RawURLEncoding.DecodeString(r)
			nfsPKeysBytes = append(nfsPKeysBytes, b)
		}
		handler.encryption = &encryption.ClientInstance{}
		if err := handler.encryption.Init(nfsPKeysBytes, a.XorMode, a.Seconds, a.Padding); err != nil {
			return nil, errors.New("failed to use encryption").Base(err)
		}
	}

	handler.testpre = a.Testpre
	if handler.testpre > 0 {
		handler.preConns = make(chan *ConnExpire)
		handler.preCtx, handler.preCancel = context.WithCancel(context.Background())
	}

	if a.Reverse != nil {
		rvsCtx := session.ContextWithInbound(ctx, &session.Inbound{
			Tag:           a.Reverse.Tag,
			Name:          "vless-reverse",
			User:          handler.server.User, // TODO: email
			CanSpliceCopy: 3,
		})
		if sc := a.Reverse.Sniffing; sc != nil && sc.Enabled {
			request, err := proxymanConfig.BuildSniffingRequest(sc)
			if err != nil {
				return nil, errors.New("failed to build reverse sniffing request").Base(err)
			}
			rvsCtx = session.ContextWithContent(rvsCtx, &session.Content{
				SniffingRequest: request,
			})
		}
		handler.reverse = true
		handler.closeReverse = reverse.StartIntranet(rvsCtx,
			instance.Dispatcher.DispatchLink,
			func(ctx context.Context) (context.Context, *buf.Link, error) {
				return handler.process(ctx, nil, protocol.RequestCommandRvs)
			})
	}

	if config.Multiplex != nil || xdrivePool {
		m := config.Multiplex
		if m == nil {
			m = &vless.Multiplex{}
		}
		handler.multiplex = multiplex.NewClient(handler.ctx, m, network,
			func(ctx context.Context) (context.Context, *buf.Link, error) {
				return handler.process(ctx, nil, protocol.RequestCommandMux)
			})
	}

	return handler, nil
}

// Close implements common.Closable.Close().
func (h *Handler) Close() error {
	if h.preCancel != nil {
		h.preCancel()
	}
	h.stop()
	if h.closeReverse != nil {
		h.closeReverse()
	}
	return nil
}

// dial connects to dest through the outbound's transport, with its gateway
// and its traffic counters.
func (h *Handler) dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	ob := &session.Outbound{Target: dest}
	h.parent.SetOutboundGateway(ctx, ob)
	conn, err := h.parent.Transport.Dial(session.ContextWithOutbounds(ctx, []*session.Outbound{ob}), dest)
	if err != nil {
		return nil, err
	}
	return h.parent.WrapStatConn(conn), nil
}

// preConnect keeps handing pre-connected connections to Process until Close.
func (h *Handler) preConnect(dest net.Destination) {
	// Not h.preCtx: transports such as gRPC tie a connection to the context it
	// was dialed with, and Close must not end connections that requests use.
	ctx := xctx.ContextWithID(context.Background(), session.NewID())
	for h.preCtx.Err() == nil {
		conn, err := h.dial(ctx, dest)
		if err != nil {
			if h.preCtx.Err() == nil {
				errors.LogWarningInner(ctx, err, "pre-connect failed")
			}
			continue
		}
		select {
		case h.preConns <- &ConnExpire{Conn: conn, Expire: time.Now().Add(time.Minute * 2)}: // TODO: customize & randomize
		case <-h.preCtx.Done():
			conn.Close()
			return
		}
		wait := time.NewTimer(time.Millisecond * 200) // TODO: customize & randomize
		select {
		case <-wait.C:
		case <-h.preCtx.Done():
			wait.Stop()
			return
		}
	}
}

// getPreConn waits for an unexpired pre-connected connection.
func (h *Handler) getPreConn(ctx context.Context) (stat.Connection, error) {
	for {
		var connTime *ConnExpire
		select {
		case connTime = <-h.preConns:
		case <-h.preCtx.Done():
			return nil, errors.New("closed handler")
		case <-ctx.Done():
			return nil, errors.New("failed to get a pre-connected connection").Base(ctx.Err())
		}
		// Close may have come together with the connection.
		if h.preCtx.Err() != nil {
			connTime.Conn.Close()
			return nil, errors.New("closed handler")
		}
		if time.Now().Before(connTime.Expire) {
			return connTime.Conn, nil
		}
		connTime.Conn.Close()
	}
}

// Process implements proxy.Outbound.Process().
func (h *Handler) Process(ctx context.Context, link *buf.Link) error {
	if handled, err := h.multiplex.Dispatch(ctx, link); handled {
		return err
	}
	_, _, err := h.process(ctx, link, 0)
	return err
}

// process carries link through one connection to the server. A native
// command (Mux or Rvs) has no link: process returns the connection's
// physical link and context for the multiplex engine instead.
func (h *Handler) process(ctx context.Context, link *buf.Link, command protocol.RequestCommand) (nativeCtx context.Context, nativeLink *buf.Link, err error) {
	native := command != 0
	if native {
		ob := &session.Outbound{Target: h.server.Destination}
		h.parent.SetOutboundGateway(ctx, ob)
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
	}
	ctx, cancel := context.WithCancel(ctx)
	var rawConn stat.Connection
	var timer *signal.ActivityTimer
	defer func() {
		if !native || err != nil {
			if timer != nil {
				timer.SetTimeout(0)
			}
			cancel()
			if rawConn != nil {
				rawConn.Close()
			}
		}
	}()

	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return nil, nil, errors.New("target not specified")
	}
	ob.Name = "vless"

	rec := h.server
	var conn stat.Connection

	account := rec.User.Account.(*vless.MemoryAccount)

	if !native && ob.Target.Network == net.Network_UDP && ob.Target.Port == 443 && account.Flow == vless.XRV {
		proxy.DropUDP(ctx, link.Reader)
		return nil, nil, errors.New("XTLS rejected UDP/443 traffic")
	}

	if shouldUseTestpre(proxyman.IsSMUXBrutalCarrier(ctx), h.testpre, h.reverse) {
		if h.preCtx.Err() != nil {
			return nil, nil, errors.New("closed handler")
		}
		h.initpre.Do(func() {
			for range h.testpre { // TODO: randomize
				go h.preConnect(rec.Destination)
			}
		})
		if conn, err = h.getPreConn(ctx); err != nil {
			return nil, nil, err
		}
	}

	if conn == nil {
		if err := retry.ExponentialBackoff(5, 200).On(func() error {
			var err error
			conn, err = h.parent.Transport.Dial(ctx, rec.Destination)
			if err != nil {
				return err
			}
			conn = h.parent.WrapStatConn(conn)
			return nil
		}); err != nil {
			return nil, nil, errors.New("failed to find an available destination").Base(err)
		}
	}
	rawConn = conn
	stopClose := context.AfterFunc(ctx, func() { common.Interrupt(stat.TryUnwrapStatsConn(rawConn)) })
	if !native {
		defer stopClose()
	}

	iConn := stat.TryUnwrapStatsConn(conn)
	target := ob.Target
	errors.LogInfo(ctx, "tunneling request to ", target, " via ", rec.Destination.NetAddr())

	if h.encryption != nil {
		var err error
		if conn, err = h.encryption.Handshake(conn); err != nil {
			return nil, nil, errors.New("ML-KEM-768 handshake failed").Base(err)
		}
	}

	request := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    rec.User,
		Command: command,
	}
	if !native {
		request.Command = protocol.RequestCommandTCP
		if target.Network == net.Network_UDP {
			request.Command = protocol.RequestCommandUDP
		}
		request.Address, request.Port = target.Address, target.Port
	}

	requestAddons := &encoding.Addons{
		Flow: account.Flow,
	}

	var input *bytes.Reader
	var rawInput **bytes.Buffer
	var visionCarrier proxy.VisionCarrier
	switch requestAddons.Flow {
	case vless.XRV + "-udp443":
		requestAddons.Flow = requestAddons.Flow[:16]
		fallthrough
	case vless.XRV:
		ob.CanSpliceCopy = 2
		visionCarrier = proxy.ResolveOutboundVisionCarrier(conn, iConn)
		switch request.Command {
		case protocol.RequestCommandUDP:
		case protocol.RequestCommandTCP, protocol.RequestCommandMux, protocol.RequestCommandRvs:
			if !visionCarrier.Supported() {
				return nil, nil, errors.New("XTLS only supports TLS and REALITY directly for now.").AtWarning()
			}
			if !visionCarrier.CanSpliceCopy() {
				ob.CanSpliceCopy = 3
			}
			var ok bool
			input, rawInput, ok = visionCarrier.Buffers()
			if !ok {
				return nil, nil, errors.New("XTLS failed to access TLS input buffers").AtWarning()
			}
		default:
			panic("unknown VLESS request command")
		}
	default:
		ob.CanSpliceCopy = 3
	}

	sessionPolicy := h.policyManager.ForLevel(request.User.Level)
	timer = signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	// Vision needs TLS 1.3 outside: check it before anything is sent.
	if requestAddons.Flow == vless.XRV {
		if outerTLS, ok := iConn.(interface {
			tls.Interface
			ConnectionState() gotls.ConnectionState
		}); ok {
			if err := outerTLS.HandshakeContext(ctx); err != nil {
				return nil, nil, errors.New("failed outer TLS handshake for Vision").Base(err)
			}
			if version := outerTLS.ConnectionState().Version; version != gotls.VersionTLS13 {
				return nil, nil, errors.New("failed to use "+requestAddons.Flow+", found outer tls version ", version).AtWarning()
			}
		}
	}

	trafficState := encoding.NewTrafficStateForFlow(account.ID.Bytes(), requestAddons.Flow)
	singleXUDP := request.Command == protocol.RequestCommandUDP && (requestAddons.Flow == vless.XRV || request.Port != 53 && request.Port != 443)
	if singleXUDP {
		request.Command = protocol.RequestCommandMux
	}

	bufferWriter := buf.NewBufferedWriter(buf.NewWriter(conn))
	if err := encoding.EncodeRequestHeader(bufferWriter, request, requestAddons); err != nil {
		return nil, nil, errors.New("failed to encode request header").Base(err)
	}

	// default: serverWriter := bufferWriter
	serverWriter := encoding.EncodeBodyAddons(bufferWriter, request, requestAddons, trafficState, true, ctx, conn, ob)
	if singleXUDP {
		serverWriter = xudp.NewPacketWriter(serverWriter, target, xudp.GetGlobalID(ctx))
	}

	openResponse := func() (buf.Reader, error) {
		responseAddons, err := encoding.DecodeResponseHeader(conn, request)
		if err != nil {
			return nil, errors.New("failed to decode response header").Base(err)
		}

		// default: serverReader := buf.NewReader(conn)
		serverReader := encoding.DecodeBodyAddons(conn, request, responseAddons)
		if requestAddons.Flow == vless.XRV {
			serverReader = proxy.NewVisionReader(serverReader, trafficState, false, ctx, conn, input, rawInput, ob)
		}
		if singleXUDP {
			if requestAddons.Flow == vless.XRV {
				serverReader = xudp.NewPacketReader(&buf.BufferedReader{Reader: serverReader})
			} else {
				serverReader = xudp.NewPacketReader(conn)
			}
		}
		return serverReader, nil
	}

	if native {
		bufferWriter.SetFlushNext()
		if request.Command == protocol.RequestCommandRvs {
			timer.Update()
			if requestAddons.Flow == vless.XRV {
				if err := serverWriter.WriteMultiBuffer(buf.MultiBuffer{nil}); err != nil {
					return nil, nil, err
				}
			}
			if err := bufferWriter.SetBuffered(false); err != nil {
				return nil, nil, err
			}
		}
		directLink, openErr := multiplex.OpenLink(ctx, cancel, serverWriter, timer, openResponse)
		if openErr != nil {
			return nil, nil, openErr
		}
		return ctx, directLink, nil
	}

	postRequest := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)

		clientReader := link.Reader
		bufferWriter.SetFlushNext()
		// The dispatcher gives a reader a timeout only where sniffing or user
		// stats need one, so give it one here otherwise: the header waits up
		// to 500 ms for the first payload either way. A read the timeout
		// leaves pending ends inside the wrapper, so the request is copied
		// through it as well.
		timeoutReader, ok := clientReader.(buf.TimeoutReader)
		if !ok {
			wrapper := &buf.TimeoutWrapperReader{Reader: clientReader}
			// The copy below takes every read but the one an early return
			// leaves pending; Abandon releases that one when it ends.
			defer wrapper.Abandon()
			timeoutReader = wrapper
			clientReader = wrapper
		}
		multiBuffer, err1 := timeoutReader.ReadMultiBufferTimeout(time.Millisecond * 500)
		// A client that half-closes before any payload still sends the
		// header, and the upload then ends without another read. Data that
		// comes with a read error is sent before the error ends the request,
		// as buf.Copy does.
		readErr := err1 != nil && err1 != buf.ErrReadTimeout && errors.Cause(err1) != io.EOF
		if readErr && multiBuffer.IsEmpty() {
			buf.ReleaseMulti(multiBuffer)
			return err1
		}
		// The timeout comes as buf.ErrReadTimeout with no payload; Vision
		// then pads the header.
		if !multiBuffer.IsEmpty() {
			if err := serverWriter.WriteMultiBuffer(multiBuffer); err != nil {
				return err // ...
			}
		} else {
			buf.ReleaseMulti(multiBuffer)
			if requestAddons.Flow == vless.XRV {
				mb := make(buf.MultiBuffer, 1)
				errors.LogInfo(ctx, "Insert padding with empty content to camouflage VLESS header ", mb.Len())
				if err := serverWriter.WriteMultiBuffer(mb); err != nil {
					return err // ...
				}
			}
		}
		// Flush; bufferWriter.WriteMultiBuffer now is bufferWriter.writer.WriteMultiBuffer
		if err := bufferWriter.SetBuffered(false); err != nil {
			return errors.New("failed to write A request payload").Base(err)
		}
		if readErr {
			return err1
		}
		if errors.Cause(err1) == io.EOF {
			// The request ended with its first payload, sent above; it ends
			// without another read (docs/FORK.md).
			return nil
		}

		err := buf.Copy(clientReader, serverWriter, buf.UpdateActivity(timer))
		if err != nil {
			return errors.New("failed to transfer request payload").Base(err)
		}

		// Indicates the end of request payload.
		switch requestAddons.Flow {
		default:
		}
		return nil
	}

	clientWriter := link.Writer
	getResponse := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)

		serverReader, err := openResponse()
		if err != nil {
			return err
		}

		if requestAddons.Flow == vless.XRV {
			err = encoding.XtlsRead(serverReader, clientWriter, timer, conn, trafficState, false, ctx)
		} else {
			// from serverReader.ReadMultiBuffer to clientWriter.WriteMultiBuffer
			err = buf.Copy(serverReader, clientWriter, buf.UpdateActivity(timer))
		}

		if err != nil {
			return errors.New("failed to transfer response payload").Base(err)
		}

		return nil
	}

	postRequestAndCloseWrite := task.OnSuccess(postRequest, func() error {
		if trafficState != nil && trafficState.Outbound.UplinkWriterDirectCopyActive.Load() {
			rawConn, _, _ := proxy.UnwrapRawConn(conn)
			return stat.TryCloseWrite(rawConn)
		}
		return stat.TryCloseWrite(conn)
	})
	if err := task.Run(ctx, postRequestAndCloseWrite, task.OnSuccessClose(getResponse, clientWriter)); err != nil {
		return nil, nil, errors.New("connection ends").Base(err).AtInfo()
	}

	return nil, nil, nil
}
