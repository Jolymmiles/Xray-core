package multiplex

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// These tests cover the sessions of a server connection that ends: one that
// its client had ended keeps delivering its upload, every other one ends with
// the connection (docs/FORK.md). Each runs in a bubble, which also fails on a
// goroutine that a session leaves behind.

var (
	endedTCPTarget = net.TCPDestination(net.DomainAddress("example.com"), 443)
	endedUDPTarget = net.UDPDestination(net.DomainAddress("example.com"), 53)
)

func openingFrame(id uint16, target net.Destination) buf.MultiBuffer {
	frame := buf.New()
	common.Must((FrameMetadata{SessionID: id, SessionStatus: SessionStatusNew, Target: target}).WriteTo(frame))
	return buf.MultiBuffer{frame}
}

// servedSession is a dispatched session; its dispatch returns on finish.
type servedSession struct {
	ctx    context.Context
	link   *buf.Link
	finish func()
}

// upload reads what the outbound gets, and the error that ends it.
func (s servedSession) upload() (string, error) {
	var got strings.Builder
	for {
		mb, err := s.link.Reader.ReadMultiBuffer()
		got.WriteString(mb.String())
		buf.ReleaseMulti(mb)
		if err != nil {
			return got.String(), err
		}
	}
}

// serveAndClose serves a connection as an inbound does, which ends the
// connection's context once the worker has closed. The client sends frames
// and closes the connection right behind them. It returns the session that
// the frames opened, dispatched by then, and calls answer, unless nil, with
// it before the last frame.
func serveAndClose(t *testing.T, ctx context.Context, track TrackFunc, answer func(servedSession), frames ...buf.MultiBuffer) servedSession {
	t.Helper()
	log.RegisterHandler(discardLog{}) // the default one starts a goroutine
	server, client := forkLinkPair()
	ctx, cancel := context.WithCancel(ctx)
	sessions := make(chan servedSession, 1)
	worker := NewServerWorkerWithPresence(ctx, func(ctx context.Context, _ net.Destination, link *buf.Link) error {
		finished := make(chan struct{})
		sessions <- servedSession{ctx, link, sync.OnceFunc(func() { close(finished) })}
		<-finished
		return nil
	}, server, session.PresenceScope{}, track)
	last := len(frames) - 1
	for _, frame := range frames[:last] {
		common.Must(client.Writer.WriteMultiBuffer(frame))
	}
	s := <-sessions
	t.Cleanup(s.finish)
	if answer != nil {
		synctest.Wait() // the frames so far are taken
		answer(s)
	}
	common.Must(client.Writer.WriteMultiBuffer(frames[last]))
	common.Must(common.Close(client.Writer))
	<-worker.WaitClosed()
	cancel()
	synctest.Wait()
	return s
}

// A client that ends its session and closes the connection right behind it
// has sent the whole upload: the outbound gets it, also when it reads late,
// and the session's context lasts as long as its dispatch.
func TestForkServerDeliversAnEndedUploadAfterItsConnectionClosed(t *testing.T) {
	for name, target := range map[string]net.Destination{"tcp": endedTCPTarget, "udp": endedUDPTarget} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := serveAndClose(t, context.Background(), nil, nil,
					openingFrame(1, target), responseFrame(1, "up"), responseFrame(1, "load"), endFrame(1, false))
				if err := s.ctx.Err(); err != nil {
					t.Fatalf("the end of the connection ended a session that its client had ended: %v", err)
				}
				if got, err := s.upload(); got != "upload" || err != io.EOF {
					t.Fatalf("the outbound read %q and %v, want the whole upload and EOF", got, err)
				}
				s.finish()
				synctest.Wait()
				if s.ctx.Err() == nil {
					t.Fatal("the session's context outlives its dispatch")
				}
			})
		})
	}
}

// Every other session ends with its connection. The outbound of one that was
// still open reads what had come, and then no end of a whole upload.
func TestForkServerCutsASessionThatItsClientDidNotEndWell(t *testing.T) {
	closeResponse := func(s servedSession) { common.Must(common.Close(s.link.Writer)) }
	for name, test := range map[string]struct {
		answer func(servedSession)
		last   buf.MultiBuffer
		upload string
		end    error
	}{
		"open":                            {nil, responseFrame(1, "oad"), "upload", io.ErrClosedPipe},
		"ended with an error":             {nil, endFrame(1, true), "upl", io.EOF},
		"ended by its target's reply end": {closeResponse, endFrame(1, false), "upl", io.EOF},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := serveAndClose(t, context.Background(), nil, test.answer,
					openingFrame(1, endedTCPTarget), responseFrame(1, "upl"), test.last)
				if s.ctx.Err() == nil {
					t.Fatal("the session goes on after its connection")
				}
				if got, err := s.upload(); got != test.upload || err != test.end {
					t.Fatalf("the outbound read %q and %v, want %q and %v", got, err, test.upload, test.end)
				}
			})
		})
	}
}

// heldInterrupt holds the interrupt that a closed worker gives its reader
// before it ends its sessions, as a connection does whose Close blocks.
type heldInterrupt struct {
	buf.Reader
	released <-chan struct{}
}

func (r heldInterrupt) Interrupt() {
	<-r.released
	common.Interrupt(r.Reader)
}

// The sessions of a closed connection end without waiting for the
// connection's Close, which can block: an open one, and one that its client
// had ended but whose user was removed.
func TestForkServerEndsItsSessionsWithoutWaitingForItsConnection(t *testing.T) {
	for name, test := range map[string]struct {
		last   buf.MultiBuffer
		upload string
		end    error
	}{
		"open":                       {responseFrame(1, "oad"), "upload", io.ErrClosedPipe},
		"ended, of a removed user's": {endFrame(1, false), "upl", io.EOF},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				log.RegisterHandler(discardLog{})
				released := make(chan struct{})
				t.Cleanup(func() { close(released) })
				server, client := forkLinkPair()
				sessions := make(chan servedSession, 1)
				worker := NewServerWorkerWithPresence(context.Background(), func(ctx context.Context, _ net.Destination, link *buf.Link) error {
					finished := make(chan struct{})
					sessions <- servedSession{ctx, link, sync.OnceFunc(func() { close(finished) })}
					<-finished
					return nil
				}, &buf.Link{Reader: heldInterrupt{server.Reader, released}, Writer: server.Writer}, session.PresenceScope{},
					func(context.Context) (context.Context, func(), error) { return nil, nil, io.ErrClosedPipe })
				for _, frame := range []buf.MultiBuffer{openingFrame(1, endedTCPTarget), responseFrame(1, "upl"), test.last} {
					common.Must(client.Writer.WriteMultiBuffer(frame))
				}
				s := <-sessions
				t.Cleanup(s.finish)
				synctest.Wait() // the frames are taken
				worker.Close()
				synctest.Wait()
				select {
				case <-worker.WaitClosed():
					t.Fatal("the worker did not wait for its reader's interrupt")
				default:
				}
				if s.ctx.Err() == nil {
					t.Error("the session waits for its connection's Close")
				}
				if got, err := s.upload(); got != test.upload || err != test.end {
					t.Errorf("the outbound read %q and %v, want %q and %v", got, err, test.upload, test.end)
				}
			})
		})
	}
}

// boundSession is an open session of a server carrier that nothing dispatched.
func boundSession(link buf.Link) *Session {
	c := newCarrier(context.Background(), link, time.Minute, false)
	s := &Session{parent: c, phase: outputOpen, ID: 1, target: net.Destination{Network: net.Network_TCP}}
	s.flow = newInboundFlow(context.Background(), [8]byte{})
	s.flow.binding = s
	c.Lock()
	c.admitLocked(s)
	c.Unlock()
	return s
}

// Whatever ends an open session once its connection has ended, its upload
// was cut short.
func TestForkServerSealsACutUploadWithAnError(t *testing.T) {
	log.RegisterHandler(discardLog{})
	for name, end := range map[string]func(*Session){
		"the worker":                          func(s *Session) { s.abort() },
		"the session's dispatch":              func(s *Session) { s.flow.settle() },
		"the outbound closes the reply":       func(s *Session) { common.Must(s.Close()) },
		"the outbound interrupts the reply":   func(s *Session) { s.Interrupt() },
		"the outbound interrupts a UDP reply": func(s *Session) { (&flowOutput{s.flow}).Interrupt() },
		"data that is refused": func(s *Session) {
			if publish(s, buf.MultiBuffer{buf.FromBytes([]byte("oad"))}, nil, 0) == nil {
				t.Error("a closed connection's session took data")
			}
		},
	} {
		released := make(chan struct{})
		link, _ := forkLinkPair()
		s := boundSession(buf.Link{Reader: heldInterrupt{link.Reader, released}, Writer: link.Writer})
		common.Must(s.flow.accept(buf.MultiBuffer{buf.FromBytes([]byte("upl"))}, s))
		s.parent.Close()
		end(s)
		got, err := servedSession{link: &buf.Link{Reader: s.flow}}.upload()
		if got != "upl" || err != io.ErrClosedPipe || s.flow.settle() {
			t.Errorf("ended by %s: the outbound read %q and %v, want %q and %v", name, got, err, "upl", io.ErrClosedPipe)
		}
		close(released)
	}
}

// An END that comes as the connection ends either makes the upload whole or
// comes too late, never a part of both.
func TestForkServerEndAndClosedConnectionDecideOnce(t *testing.T) {
	log.RegisterHandler(discardLog{})
	for range 20000 {
		link, _ := forkLinkPair()
		s := boundSession(*link)
		start := make(chan struct{})
		whole := make(chan bool)
		go func() { <-start; s.parent.Close(); whole <- s.flow.settle() }()
		close(start)
		s.endByClient(false)
		settled := <-whole
		if _, err := s.flow.ReadMultiBuffer(); settled != (err == io.EOF) {
			t.Fatalf("whole %v, but the outbound reads %v", settled, err)
		}
	}
}

// The sessions of a bridge's connection to its portal end with it, as
// upstream's do.
func TestForkServerEndsReverseSessionsWithTheirConnection(t *testing.T) {
	for name, last := range map[string]buf.MultiBuffer{"open": responseFrame(1, "oad"), "ended": endFrame(1, false)} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := serveAndClose(t, session.ContextWithIsReverseMux(context.Background(), true), nil, nil,
					openingFrame(1, endedTCPTarget), responseFrame(1, "upl"), last)
				if s.ctx.Err() == nil {
					t.Fatal("the session goes on after its connection")
				}
				if got, err := s.upload(); err != io.EOF {
					t.Fatalf("the outbound read %q and %v, want EOF", got, err)
				}
			})
		})
	}
}

// A target that does not read holds an ended session no longer than an
// application holds the rest of its reply.
func TestForkServerBoundsAnEndedUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := serveAndClose(t, context.Background(), nil, nil,
			openingFrame(1, endedTCPTarget), responseFrame(1, "upload"), endFrame(1, false))
		time.Sleep(tailTimeout - time.Second)
		if err := s.ctx.Err(); err != nil {
			t.Fatalf("the ended session was cut before its time: %v", err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if s.ctx.Err() == nil {
			t.Fatalf("the ended session goes on %v after its connection closed", tailTimeout)
		}
	})
}

// A session that outlasts its connection is tracked for its user until it is
// over, and ends when the user is removed, also with the connection.
func TestForkServerTracksAnEndedUploadForItsUser(t *testing.T) {
	frames := func() []buf.MultiBuffer {
		return []buf.MultiBuffer{openingFrame(1, endedTCPTarget), responseFrame(1, "upload"), endFrame(1, false)}
	}
	t.Run("removed later", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var remove context.CancelFunc
			released := false
			s := serveAndClose(t, context.Background(), func(ctx context.Context) (context.Context, func(), error) {
				ctx, remove = context.WithCancel(ctx)
				return ctx, func() { released = true; remove() }, nil
			}, nil, frames()...)
			if remove == nil || released || s.ctx.Err() != nil {
				t.Fatalf("tracked %v, released %v, context %v, want a tracked session that goes on", remove != nil, released, s.ctx.Err())
			}
			remove()
			synctest.Wait()
			if !released || s.ctx.Err() == nil {
				t.Fatalf("released %v, context %v after the user was removed", released, s.ctx.Err())
			}
		})
	})
	t.Run("removed with the connection", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := serveAndClose(t, context.Background(), func(context.Context) (context.Context, func(), error) {
				return nil, nil, io.ErrClosedPipe
			}, nil, frames()...)
			if s.ctx.Err() == nil {
				t.Fatal("the session of a removed user goes on after its connection")
			}
		})
	})
	t.Run("over", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			released := false
			s := serveAndClose(t, context.Background(), func(ctx context.Context) (context.Context, func(), error) {
				return ctx, func() { released = true }, nil
			}, nil, frames()...)
			s.finish()
			synctest.Wait()
			if !released {
				t.Fatal("the session is tracked after its dispatch returned")
			}
		})
	})
}

// The inbound lends its connection's addresses from a pool and takes them
// back when the connection ends. A session that goes on has its own.
func TestForkServerSessionsOwnTheAddressesOfTheirConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		addresses := net.AcquireTCPConnectionAddresses(
			&net.TCPAddr{IP: net.IP{192, 0, 2, 7}, Port: 40000}, &net.TCPAddr{IP: net.IP{198, 51, 100, 1}, Port: 443})
		source, local := addresses.Source(), addresses.Local()
		s := serveAndClose(t, session.ContextWithInbound(context.Background(), &session.Inbound{
			Source: source, Local: local, User: vlessUser("alice", "57575757-5757-5757-5757-575757575757"),
		}), nil, nil, openingFrame(1, endedTCPTarget), endFrame(1, false))
		inbound := session.InboundFromContext(s.ctx)
		from := session.AccessMessageFromContext(s.ctx).From.(net.Destination)
		for _, a := range []struct {
			name      string
			got, lent net.Destination
		}{{"source", inbound.Source, source}, {"local", inbound.Local, local}, {"logged source", from, source}} {
			if a.got.NetAddr() != a.lent.NetAddr() {
				t.Errorf("the session's %s is %v, want %v", a.name, a.got, a.lent)
			}
			if a.got.Address == a.lent.Address {
				t.Errorf("the session's %s address is the one lent to its connection", a.name)
			}
		}
	})
}
