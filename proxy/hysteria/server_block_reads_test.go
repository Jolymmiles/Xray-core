package hysteria

import (
	"bytes"
	"context"
	"errors"
	"io"
	stdnet "net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// uploadConn is a stream that has received data and then ends with end. It
// records the calls: the length asked for by Read, 0 for a Peek.
type uploadConn struct {
	stdnet.Conn
	data  []byte
	end   error
	calls []int
}

func (c *uploadConn) Peek(p []byte) (int, error) {
	c.calls = append(c.calls, 0)
	if len(c.data) == 0 {
		return 0, c.end
	}
	return copy(p, c.data), nil
}

func (c *uploadConn) Read(p []byte) (int, error) {
	c.calls = append(c.calls, len(p))
	if len(c.data) == 0 {
		return 0, c.end
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	return n, nil
}

func (c *uploadConn) Close() error {
	c.calls = append(c.calls, -1)
	return nil
}

// Each read of a QUIC stream takes its lock and may announce new credit, so an
// upload is read in blocks. The block is taken after the wait for data: a
// stream that is silent holds none.
func TestServerReadsUploadsInBlocks(t *testing.T) {
	const block = 32768
	reset := errors.New("reset by the client")
	for _, tt := range []struct {
		size  int
		end   error
		reads []int32 // what the reader hands on
	}{
		{0, io.EOF, nil},
		{1, io.EOF, []int32{1}},
		{buf.Size + 1, io.EOF, []int32{buf.Size + 1}},
		{block, reset, []int32{block}},
		{2*block + 5, reset, []int32{block, block, 5}},
	} {
		payload := make([]byte, tt.size)
		for i := range payload {
			payload[i] = byte(i ^ i>>8 ^ i>>16) // no two buffers alike
		}
		conn := &uploadConn{data: payload, end: tt.end}
		reader := newServerStreamReader(conn, conn)
		var got []byte
		var reads []int32
		for {
			mb, err := reader.ReadMultiBuffer()
			for _, b := range mb {
				if b == nil {
					continue
				}
				if b.Cap() > buf.Size {
					t.Errorf("a buffer of %d bytes, longer than others expect", b.Cap())
				}
				got = append(got, b.Bytes()...)
			}
			if n := mb.Len(); n > 0 {
				reads = append(reads, n)
			}
			buf.ReleaseMulti(mb)
			if err != nil {
				if !errors.Is(err, tt.end) {
					t.Errorf("%d bytes: the stream ended with %v, want %v", tt.size, err, tt.end)
				}
				break
			}
		}
		if !slices.Equal(reads, tt.reads) || !bytes.Equal(got, payload) {
			t.Errorf("%d bytes were read as %v, want %v, same bytes: %v", tt.size, reads, tt.reads, bytes.Equal(got, payload))
		}
		if want := slices.Repeat([]int{0, block}, len(tt.reads)+1); !slices.Equal(conn.calls, want) {
			t.Errorf("%d bytes took the calls %v, want %v", tt.size, conn.calls, want)
		}
	}
}

// waitingConn looks at what is borrowed while the reader waits, and fails its
// first wait with a deadline.
type waitingConn struct {
	uploadConn
	waits []int32
	taken *atomic.Int32
}

func (c *waitingConn) Peek(p []byte) (int, error) {
	c.waits = append(c.waits, c.taken.Load())
	if len(c.waits) == 1 {
		return 0, os.ErrDeadlineExceeded
	}
	return c.uploadConn.Peek(p)
}

// A silent stream holds no block, and a deadline that ends the wait is told.
func TestServerWaitsForUploadsWithoutABlock(t *testing.T) {
	var taken atomic.Int32
	newBlock := streamBlockPool.New
	streamBlockPool = sync.Pool{New: func() any { taken.Add(1); return newBlock() }}
	defer func() { streamBlockPool = sync.Pool{New: newBlock} }()
	conn := &waitingConn{uploadConn: uploadConn{data: []byte("later"), end: io.EOF}, taken: &taken}
	reader := newServerStreamReader(conn, conn)
	if mb, err := reader.ReadMultiBuffer(); !errors.Is(err, os.ErrDeadlineExceeded) || !mb.IsEmpty() {
		t.Fatalf("a passed deadline returned %v and %v", mb, err)
	}
	mb, err := reader.ReadMultiBuffer()
	if err != nil || mb.String() != "later" {
		t.Fatalf("read %q and %v", mb.String(), err)
	}
	buf.ReleaseMulti(mb)
	if !slices.Equal(conn.waits, []int32{0, 0}) || taken.Load() != 1 {
		t.Fatalf("blocks held while waiting: %v, taken: %d", conn.waits, taken.Load())
	}
}

func TestServerStreamReaderInterrupts(t *testing.T) {
	conn := new(uploadConn)
	common.Interrupt(newServerStreamReader(conn, conn))
	if !slices.Equal(conn.calls, []int{-1}) {
		t.Fatalf("calls of the stream: %v, want its end", conn.calls)
	}
}

type uploadDispatcher struct {
	routing.Dispatcher
	link *buf.Link
}

func (d *uploadDispatcher) DispatchLink(_ context.Context, _ net.Destination, link *buf.Link) error {
	d.link = link
	return nil
}

type countedBytes struct{ atomic.Int64 }

func (c *countedBytes) Value() int64      { return c.Load() }
func (c *countedBytes) Set(n int64) int64 { return c.Swap(n) }

// The server reads uploads this way, and through the counter of the inbound.
func TestServerProcessReadsInBlocks(t *testing.T) {
	const address = "192.0.2.1:443"
	wire := append([]byte{byte(len(address))}, address...)
	wire = append(wire, 0)
	upload := make([]byte, 3*buf.Size)
	conn := &processConn{uploadConn: uploadConn{data: append(wire, upload...), end: io.EOF}}
	var counter countedBytes
	dispatcher := new(uploadDispatcher)
	ctx := session.ContextWithInbound(context.Background(), new(session.Inbound))
	if err := new(Server).Process(ctx, net.Network_TCP, &stat.CounterConnection{Connection: conn, ReadCounter: &counter}, dispatcher); err != nil {
		t.Fatal(err)
	}
	mb, err := dispatcher.link.Reader.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(mb)
	if int(mb.Len()) != len(upload) {
		t.Errorf("the first read has %d bytes, want %d", mb.Len(), len(upload))
	}
	if got, want := counter.Load(), int64(len(wire)+len(upload)); got != want {
		t.Errorf("counted %d bytes, want %d", got, want)
	}
}

type processConn struct{ uploadConn }

func (*processConn) Write(p []byte) (int, error) { return len(p), nil }
func (*processConn) RemoteAddr() stdnet.Addr {
	return &stdnet.TCPAddr{IP: stdnet.IPv4(192, 0, 2, 9), Port: 1}
}
func (*processConn) SetReadDeadline(time.Time) error { return nil }

// The storage a request was parsed in goes to the next one at once.
func TestServerDestinationOutlivesItsRequest(t *testing.T) {
	read := func(address string) net.Destination {
		wire := append([]byte{byte(len(address))}, address...)
		destination, err := readServerDestination(&uploadConn{data: append(wire, 0), end: io.EOF})
		if err != nil {
			t.Fatal(err)
		}
		return destination
	}
	for range 1000 { // the pool may hand out new storage now and then
		first := read("first.example:443")
		read("other.example:443")
		if got := first.Address.Domain(); got != "first.example" {
			t.Fatalf("the destination became %q with the next request", got)
		}
	}
}

// The stream of a real connection is read in blocks, and an interrupted link
// ends it at once.
func TestServerReadsQUICStreamsInBlocks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	settings := newHysteriaTestSettings()
	port := reserveUDPPort(t)
	accepted := make(chan stat.Connection, 1)
	listener, err := hysteria.Listen(hysteria.ContextWithValidator(ctx, account.NewValidator(ctx)), net.LocalHostIP, port, settings, func(_ context.Context, conn stat.Connection) { accepted <- conn })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client := dialHysteria(t, hysteria.ContextWithDatagram(ctx, false), net.TCPDestination(net.DomainAddress("localhost"), port), settings)
	defer client.Close()
	if err := WriteTCPRequest(client, "192.0.2.1:443"); err != nil {
		t.Fatal(err)
	}
	var conn stat.Connection
	select {
	case conn = <-accepted:
	case <-ctx.Done():
		t.Fatal("the server accepted no stream")
	}
	defer conn.Close()
	server := &Server{validator: account.NewValidator(ctx), sessionPolicy: policy.SessionDefault()}
	dispatcher := new(uploadDispatcher)
	if err := server.Process(session.ContextWithInbound(ctx, new(session.Inbound)), net.Network_TCP, conn, dispatcher); err != nil {
		t.Fatal(err)
	}
	reader := dispatcher.link.Reader
	if _, ok := reader.(*serverStreamReader); !ok {
		t.Fatalf("the stream is read by a %T", reader)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := common.Interrupt(reader); err != nil {
		t.Fatal(err)
	}
	mb, err := reader.ReadMultiBuffer()
	buf.ReleaseMulti(mb)
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the interrupted stream returned %v", err)
	}
}

var errStorageHeld = errors.New("the storage of the request is held")

type storageDispatcher struct{ routing.Dispatcher }

// DispatchLink lasts as long as the stream. What the request was parsed in is
// back in the pool by then.
func (storageDispatcher) DispatchLink(context.Context, net.Destination, *buf.Link) error {
	if serverTCPRequestPool.Get() == nil {
		return errStorageHeld
	}
	return nil
}

func TestServerReturnsRequestStorageBeforeTheStreamEnds(t *testing.T) {
	const address = "192.0.2.1:443"
	wire := append([]byte{byte(len(address))}, address...)
	wire = append(wire, 0)
	for range 50 { // the pool may drop what it is given now and then
		serverTCPRequestPool = sync.Pool{}
		conn := &processConn{uploadConn: uploadConn{data: slices.Clone(wire), end: io.EOF}}
		ctx := session.ContextWithInbound(context.Background(), new(session.Inbound))
		err := new(Server).Process(ctx, net.Network_TCP, conn, storageDispatcher{})
		if err == nil {
			return
		}
		if !errors.Is(err, errStorageHeld) {
			t.Fatal(err)
		}
	}
	t.Fatal(errStorageHeld)
}
