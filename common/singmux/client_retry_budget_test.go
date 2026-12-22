package singmux

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
)

type openOutcome byte

const (
	refusedOnOpen       openOutcome = iota // an H2MUX 503 before the CONNECT returns
	refusedAfterRequest                    // opened, closed before its status
	refusedAfterData                       // as above, but after "hello" was read
	served                                 // the status, then an echo
)

// scriptedSession is one carrier that works; each stream it opens takes the
// next outcome of the script, and the last outcome repeats.
type scriptedSession struct {
	mu     sync.Mutex
	script []openOutcome
	opens  int
	peers  sync.WaitGroup
}

func (s *scriptedSession) OpenStream(_ context.Context, accounted func()) (net.Conn, error) {
	accounted()
	s.mu.Lock()
	outcome := s.script[min(s.opens, len(s.script)-1)]
	s.opens++
	s.mu.Unlock()
	if outcome == refusedOnOpen {
		return nil, &h2StatusError{code: http.StatusServiceUnavailable}
	}
	client, server := net.Pipe()
	s.peers.Go(func() {
		defer server.Close()
		_ = server.SetDeadline(time.Now().Add(5 * time.Second))
		if _, _, err := readStreamRequest(server); err != nil || outcome == refusedAfterRequest {
			return
		}
		if outcome == refusedAfterData {
			_, _ = io.CopyN(io.Discard, server, int64(len("hello")))
			return
		}
		if err := writeStreamResponse(server, nil); err != nil {
			return
		}
		_, _ = io.Copy(server, server)
	})
	return &smuxEndStream{Conn: client}, nil
}

// smuxEndStream ends reads and writes as the SMUX engine does: with io.EOF
// once the peer closed the stream, with io.ErrClosedPipe after a local close.
type smuxEndStream struct {
	net.Conn
	closed atomic.Bool
}

func (s *smuxEndStream) Write(payload []byte) (int, error) {
	n, err := s.Conn.Write(payload)
	if errors.Is(err, io.ErrClosedPipe) && !s.closed.Load() {
		err = io.EOF
	}
	return n, err
}

func (s *smuxEndStream) Close() error {
	s.closed.Store(true)
	return s.Conn.Close()
}

func (s *scriptedSession) NumStreams() int { return 0 }
func (s *scriptedSession) IsClosed() bool  { return false }
func (s *scriptedSession) Close() error    { return nil }

func (s *scriptedSession) opened() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opens
}

// One dispatch opens its stream once and reopens it at most
// recoveryAttempts times, whether the server refuses it while it opens, after
// its request, or both in turn, and it uses that whole budget before it
// fails (SPEC.md).
func TestDispatchSharesOneBudgetBetweenRefusals(t *testing.T) {
	for _, test := range []struct {
		name           string
		maxConnections int
		script         []openOutcome
		wantOpens      int
		wantReply      bool
	}{
		{
			name:           "a refusal after the request does not renew the budget",
			maxConnections: 1,
			script:         []openOutcome{refusedOnOpen, refusedAfterRequest, served},
			wantOpens:      2,
		},
		{
			name:           "refused while opening only",
			maxConnections: 3,
			script:         []openOutcome{refusedOnOpen},
			wantOpens:      4,
		},
		{
			name:           "refused after the request only",
			maxConnections: 3,
			script:         []openOutcome{refusedAfterRequest},
			wantOpens:      4,
		},
		{
			name:           "both kinds in turn",
			maxConnections: 3,
			script:         []openOutcome{refusedOnOpen, refusedAfterRequest, refusedOnOpen, refusedAfterRequest, served},
			wantOpens:      4,
		},
		{
			name:           "a replacement refused while it opens is opened again",
			maxConnections: 3,
			script:         []openOutcome{refusedAfterRequest, refusedOnOpen, refusedOnOpen, served},
			wantOpens:      4,
			wantReply:      true,
		},
		{
			name:           "a replacement refused during the replay is replaced on the same carrier",
			maxConnections: 3,
			script:         []openOutcome{refusedAfterData, refusedAfterRequest, served},
			wantOpens:      3,
			wantReply:      true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := &scriptedSession{script: test.script}
			client := &Client{
				dialer:           &errorDialer{err: errors.New("the client dialed a new carrier")},
				protocol:         "h2mux",
				logicalHalfClose: "off",
				maxConnections:   test.maxConnections,
				streamLimit:      defaultMinStreams,
				sessions:         []clientSession{session},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			clientLink, peerLink := linkPair()
			dispatched := make(chan error, 1)
			go func() {
				dispatched <- client.Dispatch(ctx, clientLink, X.TCPDestination(X.DomainAddress("example.com"), 443))
			}()
			t.Cleanup(func() {
				cancel()
				_ = client.Close()
				session.peers.Wait()
			})
			if err := peerLink.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("hello"))}); err != nil {
				t.Fatal(err)
			}
			if test.wantReply {
				reply, err := peerLink.Reader.ReadMultiBuffer()
				got := reply.String()
				buf.ReleaseMulti(reply)
				if err != nil || got != "hello" {
					t.Errorf("reply = (%q, %v), want hello", got, err)
				}
			} else {
				select {
				case err := <-dispatched:
					if err != nil && ctx.Err() != nil {
						t.Errorf("the dispatch did not end by itself: %v", err)
					}
				case <-time.After(3 * time.Second):
					t.Error("the dispatch did not end")
				}
			}
			if got := session.opened(); got != test.wantOpens {
				t.Errorf("streams opened = %d, want %d: once and %d reopens", got, test.wantOpens, client.recoveryAttempts())
			}
		})
	}
}

// refusingConn is a stream the peer refused: writes fail with io.EOF once
// accept bytes were taken, and after a local close with io.ErrClosedPipe. A
// read waits for either, and a local close hides the refusal from it.
type refusingConn struct {
	net.Conn
	accept    int
	readWaits bool
	closed    chan struct{}
	closeOnce sync.Once
}

func newRefusingConn(accept int, readWaits bool) *refusingConn {
	return &refusingConn{accept: accept, readWaits: readWaits, closed: make(chan struct{})}
}

func (c *refusingConn) Write(payload []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	if len(payload) > c.accept {
		return 0, io.EOF
	}
	c.accept -= len(payload)
	return len(payload), nil
}

func (c *refusingConn) Read([]byte) (int, error) {
	if !c.readWaits {
		return 0, io.EOF
	}
	<-c.closed
	return 0, io.ErrClosedPipe
}

func (c *refusingConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

// A replacement the server refuses during the replay is replaced for that
// reason. The client closes such a stream, and its own close used to be
// reported as the cause: the dispatch then retired a carrier that works.
func TestRetryConnKeepsTheCauseOfAFailedReplay(t *testing.T) {
	for _, trigger := range []string{"write", "read"} {
		t.Run(trigger, func(t *testing.T) {
			var causes []error
			replacements := []net.Conn{newRefusingConn(0, true), newRefusingConn(0, true)}
			connection := newBoundedRetryConn(t.Context(), newRefusingConn(len("hello"), false), func(_ context.Context, cause error) (net.Conn, error) {
				causes = append(causes, cause)
				if len(causes) > len(replacements) {
					return nil, errors.New("no more streams")
				}
				return replacements[len(causes)-1], nil
			}, 3)
			defer connection.Close()
			if _, err := connection.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			var err error
			if trigger == "write" {
				_, err = connection.Write([]byte("world"))
			} else {
				_, err = connection.Read(make([]byte, 1))
			}
			if err == nil {
				t.Fatalf("%s succeeded without a stream", trigger)
			}
			if len(causes) != 3 {
				t.Fatalf("streams replaced %d times, want 3", len(causes))
			}
			for index, cause := range causes {
				if !streamRefused(cause) {
					t.Errorf("cause of replacement %d = %v, want the refusal", index+1, cause)
				}
			}
		})
	}
}

// A replacement that cannot be opened for another reason than a refusal, as a
// failed carrier dial, ends the stream. The read and the write of a dispatch
// both meet the failed stream: the second one used to dial again, for the
// error of the client's own close, and so retired a carrier that works.
func TestRetryConnOpensNoReplacementAfterAFailedDial(t *testing.T) {
	dialErr := errors.New("carrier dial failed")
	var causes []error
	connection := newBoundedRetryConn(t.Context(), newRefusingConn(len("hello"), true), func(_ context.Context, cause error) (net.Conn, error) {
		causes = append(causes, cause)
		return nil, dialErr
	}, 4)
	defer connection.Close()
	if _, err := connection.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write([]byte("world")); !errors.Is(err, io.EOF) {
		t.Fatalf("write on the refused stream = %v, want io.EOF", err)
	}
	if _, err := connection.Read(make([]byte, 1)); err == nil {
		t.Fatal("read succeeded without a stream")
	}
	if len(causes) != 1 || !streamRefused(causes[0]) {
		t.Fatalf("replacements opened for %v, want one for the refusal", causes)
	}
}

// Once the budget is spent, a refusal during the last replay is the error of
// the dispatch, not the close with which the client ended that stream.
func TestRetryConnReportsTheRefusalOfTheLastReplay(t *testing.T) {
	for _, trigger := range []string{"write", "read"} {
		t.Run(trigger, func(t *testing.T) {
			connection := newBoundedRetryConn(t.Context(), newRefusingConn(len("hello"), false), func(context.Context, error) (net.Conn, error) {
				return newRefusingConn(0, true), nil
			}, 1)
			defer connection.Close()
			if _, err := connection.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			var err error
			if trigger == "write" {
				_, err = connection.Write([]byte("world"))
			} else {
				_, err = connection.Read(make([]byte, 1))
			}
			if !errors.Is(err, io.EOF) {
				t.Fatalf("%s after the refused replay = %v, want the refusal", trigger, err)
			}
		})
	}
}
