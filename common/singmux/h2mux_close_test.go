package singmux

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

// stuckResponseDispatcher answers a stream with more than the client's
// window allows and returns once the test saw the reply stall, as an
// outbound whose idle timer ends Process while its response copy is parked
// on HTTP/2 flow control.
type stuckResponseDispatcher struct {
	release chan struct{}
}

func (*stuckResponseDispatcher) Dispatch(context.Context, X.Destination) (*transport.Link, error) {
	return nil, errors.New("not used")
}
func (*stuckResponseDispatcher) Start() error { return nil }
func (*stuckResponseDispatcher) Close() error { return nil }

func (d *stuckResponseDispatcher) DispatchLink(ctx context.Context, _ X.Destination, link *transport.Link) error {
	go func() {
		reply := buf.New()
		reply.Extend(100)
		_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{reply})
	}()
	select {
	case <-d.release:
	case <-ctx.Done():
	}
	return errors.New("idle timeout")
}

// rawH2MuxClient speaks HTTP/2 frames directly, so that it can grant a
// stream window of 2 bytes: the 1-byte stream status and 1 byte of the
// reply.
type rawH2MuxClient struct {
	framer  *http2.Framer
	writeMu sync.Mutex
	data    chan int
	ended   chan http2.Frame
}

func startRawH2MuxClient(t *testing.T, service *Service) *rawH2MuxClient {
	t.Helper()
	clientConnection, serverConnection := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- service.NewConnection(ctx, serverConnection) }()
	t.Cleanup(func() {
		cancel()
		_ = clientConnection.Close()
		select {
		case <-result:
		case <-time.After(2 * time.Second):
			t.Error("H2MUX service did not stop after carrier close")
		}
	})
	client := &rawH2MuxClient{
		framer: http2.NewFramer(clientConnection, clientConnection),
		data:   make(chan int, 16),
		ended:  make(chan http2.Frame, 1),
	}
	go client.readFrames()
	client.write(t, func() error {
		if _, err := clientConnection.Write([]byte{carrierVersionPlain, protocolH2MUX}); err != nil {
			return err
		}
		if _, err := clientConnection.Write([]byte(http2.ClientPreface)); err != nil {
			return err
		}
		return client.framer.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 2})
	})
	return client
}

func (c *rawH2MuxClient) write(t *testing.T, write func() error) {
	t.Helper()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := write(); err != nil {
		t.Fatal(err)
	}
}

func (c *rawH2MuxClient) readFrames() {
	for {
		frame, err := c.framer.ReadFrame()
		if err != nil {
			return
		}
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if !frame.IsAck() {
				c.writeMu.Lock()
				_ = c.framer.WriteSettingsAck()
				c.writeMu.Unlock()
			}
		case *http2.DataFrame:
			if frame.StreamID == 1 && len(frame.Data()) > 0 {
				c.data <- len(frame.Data())
			}
			if frame.StreamID == 1 && frame.StreamEnded() {
				c.ended <- frame
			}
		case *http2.RSTStreamFrame:
			if frame.StreamID == 1 {
				c.ended <- frame
			}
		}
	}
}

// When a stream's dispatch ends while its reply is parked on HTTP/2 flow
// control, the stream ends at once and its handler returns (SMB-6). Close
// waited for the lock the parked write held, so the stream lived until the
// client read or reset it, past the outbound's idle timeout.
func TestH2MuxStreamEndsWhenItsDispatchEndsWithAStuckReply(t *testing.T) {
	dispatcher := &stuckResponseDispatcher{release: make(chan struct{})}
	service := NewService(dispatcher)
	defer service.Close()
	client := startRawH2MuxClient(t, service)

	var headers bytes.Buffer
	encoder := hpack.NewEncoder(&headers)
	_ = encoder.WriteField(hpack.HeaderField{Name: ":method", Value: "CONNECT"})
	_ = encoder.WriteField(hpack.HeaderField{Name: ":authority", Value: "localhost"})
	var request bytes.Buffer
	if err := writeStreamRequest(&request, 0, X.TCPDestination(X.DomainAddress("example.com"), 443)); err != nil {
		t.Fatal(err)
	}
	client.write(t, func() error {
		if err := client.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: headers.Bytes(), EndHeaders: true}); err != nil {
			return err
		}
		return client.framer.WriteData(1, false, request.Bytes())
	})

	// The status byte and one reply byte fill the window: the reply's write
	// now waits for a window update that never comes.
	received := 0
	for received < 2 {
		select {
		case n := <-client.data:
			received += n
		case frame := <-client.ended:
			t.Fatalf("stream ended before its reply stalled: %v", frame)
		case <-time.After(2 * time.Second):
			t.Fatalf("received %d bytes, want the status and one reply byte", received)
		}
	}
	close(dispatcher.release)
	select {
	case frame := <-client.ended:
		if reset, ok := frame.(*http2.RSTStreamFrame); ok {
			t.Logf("the stream was reset with %v", reset.ErrCode)
		} else {
			t.Logf("the stream ended with %v", frame)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the stream did not end 2 s after its dispatch ended with a stuck reply")
	}
}

func (*stuckResponseDispatcher) Type() interface{} { return nil }
