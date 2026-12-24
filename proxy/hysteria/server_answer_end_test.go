package hysteria

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	hysteriatransport "github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type linkDispatcher struct {
	detachedDispatcher
	serve func(*buf.Link) error
}

func (d *linkDispatcher) DispatchLink(_ context.Context, _ net.Destination, link *buf.Link) error {
	return d.serve(link)
}

// dialServed dials a real Hysteria inbound whose outbound is serve.
func dialServed(t *testing.T, serve func(*buf.Link) error) stat.Connection {
	t.Helper()
	settings := newHysteriaTestSettings()
	server := &Server{validator: account.NewValidator(context.Background()), sessionPolicy: policy.SessionDefault()}
	port := reserveUDPPort(t)
	listener, err := hysteriatransport.Listen(hysteriatransport.ContextWithValidator(context.Background(), account.NewValidator(context.Background())), net.LocalHostIP, port, settings, func(_ context.Context, conn stat.Connection) {
		server.Process(session.ContextWithInbound(context.Background(), &session.Inbound{}), net.Network_TCP, conn, &linkDispatcher{serve: serve})
		conn.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	conn := dialHysteria(t, context.Background(), net.TCPDestination(net.DomainAddress("localhost"), port), settings)
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := WriteTCPRequest(conn, "example.com:80"); err != nil {
		t.Fatal(err)
	}
	if ok, message, err := ReadTCPResponse(conn); err != nil || !ok {
		t.Fatal(ok, message, err)
	}
	return conn
}

// The end of the answer reaches the client at once, and what the client still
// sends reaches the target.
func TestServerPassesOnTheEndOfTheAnswer(t *testing.T) {
	received := make(chan string, 1)
	ended := make(chan error, 1)
	conn := dialServed(t, func(link *buf.Link) error {
		err := link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("answer")))
		ended <- errors.Join(err, common.Close(link.Writer))
		var got []byte
		for len(got) < 5 {
			mb, err := link.Reader.ReadMultiBuffer()
			if err != nil {
				break
			}
			got = append(got, mb.String()...)
			buf.ReleaseMulti(mb)
		}
		received <- string(got)
		return nil
	})
	answer, err := io.ReadAll(conn)
	if err != nil || string(answer) != "answer" {
		t.Fatalf("read %q, %v before the client had sent anything", answer, err)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("later")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if got != "later" {
			t.Fatalf("the target received %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the target received nothing")
	}
}

type stalledConn struct {
	stat.Connection
	entered, release chan struct{}
	ended            bool
}

func (c *stalledConn) Write(p []byte) (int, error) {
	close(c.entered)
	<-c.release
	return len(p), nil
}

func (c *stalledConn) CloseWrite() error {
	c.ended = true
	return nil
}

// When the policy's timer ends a request, the dispatcher closes the writer
// although a client that reads nothing still blocks a write. Waiting for that
// write would keep the connection for ever.
func TestServerCloseDoesNotWaitForABlockedWrite(t *testing.T) {
	for name, end := range map[string]func(any) error{"close": common.Close, "interrupt": common.Interrupt} {
		t.Run(name, func(t *testing.T) {
			conn := &stalledConn{entered: make(chan struct{}), release: make(chan struct{})}
			writer := newServerStreamWriter(conn)
			wrote := make(chan error, 1)
			go func() { wrote <- writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("answer"))) }()
			<-conn.entered
			closed := make(chan error, 1)
			go func() { closed <- end(writer) }()
			select {
			case err := <-closed:
				if err != nil || conn.ended {
					t.Error(err, conn.ended)
				}
			case <-time.After(10 * time.Second):
				t.Error("waits for the blocked write")
			}
			close(conn.release)
			if err := <-wrote; err != nil {
				t.Error(err)
			}
			if err := end(writer); err != nil || !conn.ended {
				t.Error("the answer did not end after the write", err)
			}
		})
	}
}
