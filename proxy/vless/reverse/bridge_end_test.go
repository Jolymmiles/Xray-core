package reverse_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vless/reverse"
	"github.com/xtls/xray-core/testing/presence"
)

type discardLog struct{}

func (discardLog) Handle(log.Message) {}

// A reply that a bridge sent before its connection ended reaches the
// application, also one that reads it only later: the end of the connection
// must not take back what the application's side already holds, nor what
// arrived with it. The connection ends with the session's END or without it,
// or fails: its uplink refuses what the application still sends.
func TestReplyOutlivesTheConnectionOfItsBridge(t *testing.T) {
	log.RegisterHandler(discardLog{})
	for name, end := range map[string]func(bridge *pipe.Writer, uplink *pipe.Reader, upload *pipe.Writer){
		"END, then the end of the connection": func(bridge *pipe.Writer, _ *pipe.Reader, _ *pipe.Writer) {
			frame := buf.New()
			common.Must((multiplex.FrameMetadata{SessionID: 2, SessionStatus: multiplex.SessionStatusEnd}).WriteTo(frame))
			common.Must(bridge.WriteMultiBuffer(buf.MultiBuffer{frame}))
			common.Must(bridge.Close())
		},
		"end of the connection alone": func(bridge *pipe.Writer, _ *pipe.Reader, _ *pipe.Writer) {
			common.Must(bridge.Close())
		},
		"refused upload": func(_ *pipe.Writer, uplink *pipe.Reader, upload *pipe.Writer) {
			uplink.Interrupt()
			common.Must(upload.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("refused"))}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				registered := make(registrations, 1)
				endpoint := reverse.NewPublicEndpoint("reverse", registered)
				defer endpoint.Close()
				downlink, bridge := pipe.New(pipe.WithoutSizeLimit())
				defer bridge.Close()
				uplink, toBridge := pipe.New(pipe.WithoutSizeLimit())
				go func() {
					_ = endpoint.Accept(t.Context(), &buf.Link{Reader: downlink, Writer: toBridge})
				}()
				<-registered

				uploaded, upload := pipe.New(pipe.WithoutSizeLimit())
				reply, output := pipe.New(pipe.WithSizeLimit(0))
				defer reply.Interrupt()
				ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
					Target: X.TCPDestination(X.LocalHostIP, 80),
				}})
				handled := make(chan error, 1)
				go func() { handled <- endpoint.HandleConnection(ctx, &buf.Link{Reader: uploaded, Writer: output}) }()
				// The opening frame waits 100 ms for data to go with it.
				time.Sleep(time.Second)

				// The application's side holds the first frame; the endpoint
				// is held on the second.
				for _, text := range []string{"first", "last"} {
					frame := buf.New()
					common.Must((multiplex.FrameMetadata{SessionID: 2, SessionStatus: multiplex.SessionStatusKeep, Option: multiplex.OptionData}).WriteTo(frame))
					common.Must2(frame.Write([]byte{0, byte(len(text))}))
					common.Must2(frame.WriteString(text))
					common.Must(bridge.WriteMultiBuffer(buf.MultiBuffer{frame}))
				}
				synctest.Wait()
				end(bridge, uplink, upload)
				time.Sleep(5 * time.Second)

				var got string
				for {
					data, err := reply.ReadMultiBuffer()
					got += data.String()
					buf.ReleaseMulti(data)
					if err != nil {
						break
					}
					// Whatever the end of the connection still does to the
					// session happens before the next read.
					synctest.Wait()
				}
				if got != "firstlast" {
					t.Fatalf("the application read %q, want the whole reply %q", got, "firstlast")
				}
				if err := <-handled; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

// deafReader is a connection whose close does not wake a read, as gRPC's.
type deafReader struct{ buf.Reader }

// The context of a bridge's connection ends when the bridge's user or its
// inbound is removed. The connection and its sessions end with it at once:
// the endpoint does not read on for them, as it does after a failure.
func TestBridgeConnectionEndsAtOnceWithItsContext(t *testing.T) {
	log.RegisterHandler(discardLog{})
	synctest.Test(t, func(t *testing.T) {
		registered := make(registrations, 1)
		endpoint := reverse.NewPublicEndpoint("reverse", registered)
		defer endpoint.Close()
		downlink, bridge := pipe.New(pipe.WithoutSizeLimit())
		defer bridge.Close()
		connection, remove := context.WithCancel(t.Context())
		accepted := make(chan error, 1)
		go func() {
			accepted <- endpoint.Accept(connection, &buf.Link{Reader: deafReader{downlink}, Writer: buf.Discard})
		}()
		<-registered
		uploaded, _ := pipe.New(pipe.WithoutSizeLimit())
		_, output := pipe.New(pipe.WithoutSizeLimit())
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
			Target: X.TCPDestination(X.LocalHostIP, 80),
		}})
		handled := make(chan error, 1)
		go func() { handled <- endpoint.HandleConnection(ctx, &buf.Link{Reader: uploaded, Writer: output}) }()
		synctest.Wait()

		start := time.Now()
		remove()
		<-accepted
		<-handled
		if took := time.Since(start); took != 0 {
			t.Fatalf("the bridge's connection and its session ended %v after the removal", took)
		}
	})
}

// The removal of a bridge's user also ends a session that still gets the rest
// of its reply after the connection failed, and the user goes offline with it.
func TestRemovedBridgeUserEndsASessionThatStillGetsItsReply(t *testing.T) {
	log.RegisterHandler(discardLog{})
	fixture := presence.New(t)
	const email = "bridge@example.com"
	scope := fixture.Scope(t, email, "192.0.2.99")
	synctest.Test(t, func(t *testing.T) {
		registered := make(registrations, 1)
		endpoint := reverse.NewPublicEndpoint("reverse", registered)
		defer endpoint.Close()
		downlink, bridge := pipe.New(pipe.WithoutSizeLimit())
		defer bridge.Close()
		uplink, toBridge := pipe.New(pipe.WithoutSizeLimit())
		connection, remove := context.WithCancel(t.Context())
		defer remove()
		accepted := make(chan error, 1)
		go func() {
			accepted <- endpoint.AcceptWithPresence(connection, &buf.Link{Reader: downlink, Writer: toBridge}, scope)
		}()
		<-registered

		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
			Target: X.TCPDestination(X.LocalHostIP, 80),
		}})
		open := func() (upload *pipe.Writer, handled chan error) {
			uploaded, upload := pipe.New(pipe.WithoutSizeLimit())
			reply, output := pipe.New(pipe.WithSizeLimit(0))
			t.Cleanup(reply.Interrupt)
			handled = make(chan error, 1)
			go func() { handled <- endpoint.HandleConnection(ctx, &buf.Link{Reader: uploaded, Writer: output}) }()
			// The opening frame waits 100 ms for data to go with it.
			time.Sleep(time.Second)
			return upload, handled
		}
		_, slow := open()
		upload, other := open()
		for _, text := range []string{"first", "last", ""} {
			frame := buf.New()
			meta := multiplex.FrameMetadata{SessionID: 2, SessionStatus: multiplex.SessionStatusEnd}
			if text != "" {
				meta.SessionStatus, meta.Option = multiplex.SessionStatusKeep, multiplex.OptionData
			}
			common.Must(meta.WriteTo(frame))
			if text != "" {
				common.Must2(frame.Write([]byte{0, byte(len(text))}))
				common.Must2(frame.WriteString(text))
			}
			common.Must(bridge.WriteMultiBuffer(buf.MultiBuffer{frame}))
			synctest.Wait()
		}
		// The connection refuses the other session's upload and fails.
		uplink.Interrupt()
		common.Must(upload.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("refused"))}))
		synctest.Wait()
		select {
		case <-slow:
			t.Fatal("the session ended before its application read the reply")
		default:
		}

		start := time.Now()
		remove()
		<-accepted
		<-slow
		<-other
		synctest.Wait()
		if took := time.Since(start); took != 0 {
			t.Fatalf("the sessions ended %v after the removal", took)
		}
		if online := fixture.Manager().GetOnlineMap("user>>>" + email + ">>>online"); online != nil && online.Count() != 0 {
			t.Fatalf("the removed user is online from %d addresses", online.Count())
		}
	})
}

// A session can outlive the connection of its bridge to get the rest of its
// reply. The bridge's user is offline by then.
func TestBridgeUserIsOfflineOnceTheConnectionEnded(t *testing.T) {
	log.RegisterHandler(discardLog{})
	fixture := presence.New(t)
	const email = "bridge@example.com"
	scope := fixture.Scope(t, email, "192.0.2.99")
	synctest.Test(t, func(t *testing.T) {
		registered := make(registrations, 1)
		endpoint := reverse.NewPublicEndpoint("reverse", registered)
		defer endpoint.Close()
		downlink, bridge := pipe.New(pipe.WithoutSizeLimit())
		defer bridge.Close()
		uplink, toBridge := pipe.New(pipe.WithoutSizeLimit())
		connection, remove := context.WithCancel(t.Context())
		defer remove()
		accepted := make(chan error, 1)
		go func() {
			accepted <- endpoint.AcceptWithPresence(connection, &buf.Link{Reader: downlink, Writer: toBridge}, scope)
		}()
		<-registered

		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
			Target: X.TCPDestination(X.LocalHostIP, 80),
		}})
		open := func() (upload *pipe.Writer, handled chan error) {
			uploaded, upload := pipe.New(pipe.WithoutSizeLimit())
			reply, output := pipe.New(pipe.WithSizeLimit(0))
			t.Cleanup(reply.Interrupt)
			handled = make(chan error, 1)
			go func() { handled <- endpoint.HandleConnection(ctx, &buf.Link{Reader: uploaded, Writer: output}) }()
			// The opening frame waits 100 ms for data to go with it.
			time.Sleep(time.Second)
			return upload, handled
		}
		_, slow := open()
		upload, other := open()
		for _, text := range []string{"first", "last", ""} {
			frame := buf.New()
			meta := multiplex.FrameMetadata{SessionID: 2, SessionStatus: multiplex.SessionStatusEnd}
			if text != "" {
				meta.SessionStatus, meta.Option = multiplex.SessionStatusKeep, multiplex.OptionData
			}
			common.Must(meta.WriteTo(frame))
			if text != "" {
				common.Must2(frame.Write([]byte{0, byte(len(text))}))
				common.Must2(frame.WriteString(text))
			}
			common.Must(bridge.WriteMultiBuffer(buf.MultiBuffer{frame}))
			synctest.Wait()
		}
		// The connection refuses the other session's upload and fails.
		uplink.Interrupt()
		common.Must(upload.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("refused"))}))
		synctest.Wait()
		select {
		case <-slow:
			t.Fatal("the session ended before its application read the reply")
		default:
		}

		online := func() int {
			users := fixture.Manager().GetOnlineMap("user>>>" + email + ">>>online")
			if users == nil {
				return 0
			}
			return users.Count()
		}
		if online() != 1 {
			t.Fatal("the user is offline while the connection lasts")
		}
		<-accepted
		synctest.Wait()
		select {
		case <-slow:
			t.Fatal("the session ended with the connection")
		default:
		}
		if online() != 0 {
			t.Fatal("the user is online without a connection")
		}
		<-other
	})
}
