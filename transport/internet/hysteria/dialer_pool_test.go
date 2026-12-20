package hysteria

import (
	"context"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// cleanupTestDeadline bounds every wait in these tests. It is a failure
// deadline, not a latency budget: the awaited events happen on loopback.
const cleanupTestDeadline = 10 * time.Second

// startEchoListener starts a Hysteria listener that echoes every TCP stream
// until the test ends.
func startEchoListener(t *testing.T, settings *internet.MemoryStreamConfig) xnet.Destination {
	t.Helper()
	port := reserveHysteriaUDPPort(t)
	listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), settings, func(_ context.Context, conn stat.Connection) {
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return xnet.TCPDestination(xnet.DomainAddress("localhost"), xnet.Port(port))
}

// testDialer is a dialer without the background cleaner, so a test decides
// when cleanOnce runs. The test closes it when it ends.
type testDialer struct {
	*dialer
}

func newTestDialer(t *testing.T, settings *internet.MemoryStreamConfig) *testDialer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	d := &testDialer{&dialer{
		ctx:      ctx,
		cancel:   cancel,
		settings: settings,
		clients:  make(map[xnet.Destination]*client),
	}}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func (d *testDialer) dialTCP(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
	return d.Dial(ctx, dest)
}

func (d *testDialer) dialUDP(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
	return d.Dial(ContextWithDatagram(ctx, true), dest)
}

// pooled returns the client the pool holds for dest, or nil.
func (d *testDialer) pooled(dest xnet.Destination) *client {
	dest.Network = xnet.Network_UDP
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.clients[dest]
}

// echoOver carries payload over conn to the echo listener and back.
func echoOver(conn stat.Connection, payload string) error {
	if err := conn.SetDeadline(time.Now().Add(cleanupTestDeadline)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		return err
	}
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, echoed); err != nil {
		return err
	}
	if string(echoed) != payload {
		return fmt.Errorf("echo returned %q, want %q", echoed, payload)
	}
	return nil
}

// exchange proves that conn carries payload to the echo listener and back.
func exchange(t *testing.T, conn stat.Connection, payload string) {
	t.Helper()
	if err := echoOver(conn, payload); err != nil {
		t.Fatal(err)
	}
}

// dialEcho dials dest through m, carries payload to the echo listener and
// back, and closes the stream on every path. It reports failure as an error,
// so worker goroutines can call it.
func (m *testDialer) dialEcho(ctx context.Context, dest xnet.Destination, payload string) error {
	stream, err := m.dialTCP(ctx, dest)
	if err != nil {
		return fmt.Errorf("dial for %q: %w", payload, err)
	}
	if err := echoOver(stream, payload); err != nil {
		_ = stream.Close()
		return err
	}
	return stream.Close()
}

// echo dials dest through m, proves an echo exchange and closes the stream.
func (m *testDialer) echo(t *testing.T, ctx context.Context, dest xnet.Destination, payload string) {
	t.Helper()
	if err := m.dialEcho(ctx, dest, payload); err != nil {
		t.Fatal(err)
	}
}

// joinWithin waits for a worker to report on done and reports one that does
// not finish within cleanupTestDeadline.
func joinWithin[T any](t *testing.T, done <-chan T, worker string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(cleanupTestDeadline):
		t.Errorf("%s did not finish within %v", worker, cleanupTestDeadline)
	}
}

// clientResources are the transport objects of a connected client.
type clientResources struct {
	conn    *quic.Conn
	pktConn xnet.PacketConn
}

func (c *client) resources() clientResources {
	c.lock <- struct{}{}
	defer c.unlock()
	return clientResources{conn: c.conn, pktConn: c.pktConn}
}

// closedDialerClient is a pooled client of a dialer that closed.
type closedDialerClient struct {
	d         *testDialer
	dest      xnet.Destination
	client    *client
	resources clientResources
	stream    stat.Connection
	session   stat.Connection
}

// newClosedDialerClient connects a client, opens a TCP stream and a UDP
// session on it and closes the dialer, as its outbound handler does when the
// instance stops.
func newClosedDialerClient(t *testing.T) *closedDialerClient {
	t.Helper()
	settings := hysteriaTestSettings(t)
	dest := startEchoListener(t, settings)
	d := newTestDialer(t, settings)

	stream, err := d.dialTCP(context.Background(), dest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	exchange(t, stream, "before close")

	session, err := d.dialUDP(context.Background(), dest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })

	c := d.pooled(dest)
	if c == nil {
		t.Fatal("the pool holds no client after a dial")
	}
	resources := c.resources()
	if resources.conn == nil || resources.pktConn == nil {
		t.Fatal("the pooled client is not connected after a dial")
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	return &closedDialerClient{
		d:         d,
		dest:      dest,
		client:    c,
		resources: resources,
		stream:    stream,
		session:   session,
	}
}

// XTLS/Xray-core#7100: an instance that stopped kept its Hysteria
// connections open, sending keepalives, until the process exited. The
// outbound handler of a stopped instance closes its dialer, which must close
// every connection of its pool.
func TestDialerCloseClosesItsClients(t *testing.T) {
	closed := newClosedDialerClient(t)
	if c := closed.d.pooled(closed.dest); c != nil {
		t.Fatal("the pool of a closed dialer still holds its client")
	}
	if remaining := closed.client.resources(); remaining.conn != nil || remaining.pktConn != nil {
		t.Fatal("the client of a closed dialer still holds its connection")
	}
	select {
	case <-closed.resources.conn.Context().Done():
	default:
		t.Fatal("the QUIC connection of a closed dialer is still open")
	}
	if _, err := closed.resources.pktConn.WriteTo([]byte{0}, &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: 9}); !errors.Is(err, stdnet.ErrClosed) {
		t.Fatalf("the UDP socket of a closed dialer accepts writes: %v", err)
	}

	var payload [1]byte
	if _, err := closed.stream.Read(payload[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a stream of a closed dialer did not fail with a closed connection: %v", err)
	}

	sessionRead := make(chan error, 1)
	go func() {
		_, err := closed.session.Read(payload[:])
		sessionRead <- err
	}()
	select {
	case err := <-sessionRead:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("a UDP session of a closed dialer failed with %v, want EOF", err)
		}
	case <-time.After(cleanupTestDeadline):
		t.Fatal("a UDP session of a closed dialer stayed open")
	}

	if conn, err := closed.d.dialTCP(context.Background(), closed.dest); err == nil {
		_ = conn.Close()
		t.Fatal("a closed dialer accepted a dial")
	}
}

// A dial may take a client from the pool just before the dialer closes.
// That client must refuse to reconnect: a connection it opened would belong
// to no pool and nothing would ever close it. It must refuse without the
// pool lock, which the test holds.
func TestClientOfClosedDialerRefusesDialsWithoutPoolLock(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			closed := newClosedDialerClient(t)

			closed.d.mu.Lock()
			var unlock sync.Once
			release := func() { unlock.Do(closed.d.mu.Unlock) }
			t.Cleanup(release)

			dialed := make(chan error, 1)
			go func() {
				var conn stat.Connection
				var err error
				if network == "tcp" {
					conn, err = closed.client.tcp(context.Background())
				} else {
					conn, err = closed.client.udp(context.Background())
				}
				if conn != nil {
					_ = conn.Close()
				}
				dialed <- err
			}()

			select {
			case err := <-dialed:
				if err == nil {
					t.Fatal("a client of a closed dialer accepted a dial")
				}
			case <-time.After(cleanupTestDeadline):
				release()
				joinWithin(t, dialed, "the dial")
				t.Fatal("a client of a closed dialer waited for the pool lock")
			}
			release()

			if remaining := closed.client.resources(); remaining.conn != nil {
				t.Fatal("a client of a closed dialer opened a new connection")
			}
		})
	}
}

// Cleaning must not tear down a live client, and a client whose connection
// died must reconnect on the next dial.
func TestCleanerKeepsAndResetsLiveClients(t *testing.T) {
	settings := hysteriaTestSettings(t)
	dest := startEchoListener(t, settings)
	d := newTestDialer(t, settings)
	ctx := context.Background()

	d.echo(t, ctx, dest, "first")
	c := d.pooled(dest)
	if c == nil {
		t.Fatal("the pool holds no client after a dial")
	}
	first := c.resources().conn

	d.cleanOnce()
	if d.pooled(dest) != c || c.resources().conn != first {
		t.Fatal("cleaning dropped a live client")
	}

	_ = first.CloseWithError(closeErrCodeOK, "")
	d.cleanOnce()
	if d.pooled(dest) != c {
		t.Fatal("cleaning removed a client whose connection died")
	}
	if c.resources().conn != nil {
		t.Fatal("cleaning kept a dead connection")
	}

	d.echo(t, ctx, dest, "after reset")
	if second := c.resources().conn; second == nil || second == first {
		t.Fatal("a reset client did not open a new connection")
	}
}

// The cleaner may wait for a client whose dial holds the client lock, for as
// long as a handshake takes. Meanwhile dials through other clients must
// proceed, both through clients already in the pool and through new ones:
// the cleaner must not hold the pool lock while it waits.
func TestCleanerWaitingForOneClientDoesNotBlockOthers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		newClient bool
	}{
		{"ready client", false},
		{"new client", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := hysteriaTestSettings(t)
			dest := startEchoListener(t, settings)
			d := newTestDialer(t, settings)
			ctx := context.Background()

			d.echo(t, ctx, dest, "ready")
			target := dest
			if tc.newClient {
				target = startEchoListener(t, settings)
			}

			// No dial reaches this destination, so its key cannot collide
			// with a listener's.
			slowDest := xnet.UDPDestination(xnet.DomainAddress("stalled.invalid"), dest.Port)
			slow := &client{lock: make(chan struct{}, 1)}
			d.mu.Lock()
			d.clients[slowDest] = slow
			d.mu.Unlock()

			slow.lock <- struct{}{}
			var unlock sync.Once
			release := func() { unlock.Do(slow.unlock) }
			t.Cleanup(release)

			reached := make(chan struct{})
			d.cleaning = func(c *client) {
				if c == slow {
					close(reached)
				}
			}
			swept := make(chan struct{})
			go func() {
				defer close(swept)
				d.cleanOnce()
			}()
			t.Cleanup(func() {
				release()
				joinWithin(t, swept, "the cleaner pass")
			})

			select {
			case <-reached:
			case <-time.After(cleanupTestDeadline):
				t.Fatal("the cleaner did not reach the stalled client")
			}

			dialed := make(chan error, 1)
			go func() { dialed <- d.dialEcho(ctx, target, "while the cleaner waits") }()
			select {
			case err := <-dialed:
				if err != nil {
					t.Fatalf("a dial through a %s failed while the cleaner waited: %v", tc.name, err)
				}
			case <-time.After(cleanupTestDeadline):
				release()
				joinWithin(t, dialed, "the dial")
				t.Fatalf("a dial through a %s waited for the cleaner", tc.name)
			}
		})
	}
}
