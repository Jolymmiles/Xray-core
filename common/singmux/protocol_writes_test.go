package singmux

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	localsmux "github.com/xtls/xray-core/common/singmux/internal/mplsmux"
)

// recordingWriter keeps every write it is given.
type recordingWriter struct {
	writes [][]byte
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	w.writes = append(w.writes, bytes.Clone(p))
	return len(p), nil
}

// One Write on a stream is one SMUX frame, and the carrier writes each frame
// on its own: one TLS record under TLS or REALITY without flow. Each message
// of the protocol goes in one write, so that no field makes a small frame of
// its own whose constant size marks it (SMB-4).
func TestEachProtocolMessageIsOneWrite(t *testing.T) {
	destination := X.UDPDestination(X.IPAddress([]byte{8, 8, 8, 8}), 53)
	padding := bytes.Repeat([]byte{0xA5}, 300)
	for _, c := range []struct {
		name  string
		write func(io.Writer) error
		want  []byte
	}{
		{
			"stream request",
			func(w io.Writer) error { return writeStreamRequest(w, streamFlagUDP|streamFlagPacketAddr, destination) },
			[]byte{0, 3, addressIPv4, 8, 8, 8, 8, 0, 53},
		},
		{
			"datagram",
			func(w io.Writer) error { return writePacket(w, destination, []byte("payload")) },
			append([]byte{addressIPv4, 8, 8, 8, 8, 0, 53, 0, 7}, "payload"...),
		},
		{
			"padded carrier request",
			func(w io.Writer) error { return writeCarrierRequest(w, protocolSMUX, padding) },
			append([]byte{carrierVersionPadded, protocolSMUX, 1, 1, 44}, padding...),
		},
		{
			"negotiated carrier request",
			func(w io.Writer) error {
				return writeCarrierNegotiationRequest(w, protocolSMUX, padding, carrierFeatureLogicalHalfClose, [16]byte{1})
			},
			nil,
		},
		{
			"Brutal response",
			func(w io.Writer) error { return writeBrutalResponse(w, 1<<20, true, "") },
			[]byte{1, 0, 0, 0, 0, 0, 16, 0, 0},
		},
	} {
		var recorder recordingWriter
		if err := c.write(&recorder); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(recorder.writes) != 1 {
			t.Errorf("%s took %d writes of %v bytes, want one", c.name, len(recorder.writes), writeLengths(recorder.writes))
			continue
		}
		if c.want != nil && !bytes.Equal(recorder.writes[0], c.want) {
			t.Errorf("%s wrote % x, want % x", c.name, recorder.writes[0], c.want)
		}
	}
}

func writeLengths(writes [][]byte) []int {
	lengths := make([]int, len(writes))
	for i, w := range writes {
		lengths[i] = len(w)
	}
	return lengths
}

// carrierWriteRecorder keeps the length of every write to the carrier.
type carrierWriteRecorder struct {
	net.Conn
	mu     sync.Mutex
	writes []int
}

func (c *carrierWriteRecorder) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, len(p))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *carrierWriteRecorder) take() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	writes := c.writes
	c.writes = nil
	return writes
}

// On an SMUX carrier the stream request of a UDP stream is one frame and
// each datagram one more, in either direction: 8 bytes of frame header and
// the message.
func TestUDPStreamRequestAndDatagramAreOneFrameEach(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	recorder := &carrierWriteRecorder{Conn: clientConn}
	config := localsmux.DefaultConfig()
	config.KeepAliveDisabled = true
	client, err := localsmux.Client(recorder, config)
	if err != nil {
		t.Fatal(err)
	}
	server, err := localsmux.Server(serverConn, config)
	if err != nil {
		t.Fatal(err)
	}
	drained := make(chan struct{})
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
		<-drained
	})
	go func() {
		defer close(drained)
		stream, err := server.AcceptStream()
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, stream)
	}()
	stream, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	recorder.take()

	destination := X.UDPDestination(X.IPAddress([]byte{8, 8, 8, 8}), 53)
	if err := writeStreamRequest(stream, streamFlagUDP|streamFlagPacketAddr, destination); err != nil {
		t.Fatal(err)
	}
	if writes := recorder.take(); len(writes) != 1 || writes[0] != 8+9 {
		t.Errorf("stream request: carrier writes %v, want [17]", writes)
	}
	payload := buf.New()
	payload.Write(make([]byte, 40))
	writer := &packetWriter{stream: stream, destination: destination}
	if err := writer.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
		t.Fatal(err)
	}
	if writes := recorder.take(); len(writes) != 1 || writes[0] != 8+7+2+40 {
		t.Errorf("40-byte datagram: carrier writes %v, want [57]", writes)
	}
}

// BenchmarkPacketWriter writes 1200-byte datagrams, a QUIC packet's size, to
// a stream that keeps nothing.
func BenchmarkPacketWriter(b *testing.B) {
	writer := &packetWriter{stream: io.Discard, destination: X.UDPDestination(X.IPAddress([]byte{8, 8, 8, 8}), 443)}
	payload := make([]byte, 1200)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		buffer := buf.New()
		buffer.Write(payload)
		if err := writer.WriteMultiBuffer(buf.MultiBuffer{buffer}); err != nil {
			b.Fatal(err)
		}
	}
}

// A UDP stream keeps a buffer for its next datagram, but not one sized for a
// datagram far above buf.Size: a stream that once carried 64 KiB must not
// hold 64 KiB for its life.
func TestPacketWriterKeepsNoLargeBuffer(t *testing.T) {
	writer := &packetWriter{stream: io.Discard, destination: X.UDPDestination(X.IPAddress([]byte{8, 8, 8, 8}), 443)}
	for _, size := range []int{1200, 60000} {
		buffer := buf.NewWithSize(int32(size))
		buffer.Extend(int32(size))
		if err := writer.WriteMultiBuffer(buf.MultiBuffer{buffer}); err != nil {
			t.Fatal(err)
		}
	}
	if got := cap(writer.encoded); got > buf.Size {
		t.Fatalf("after a 60000-byte datagram the writer keeps %d bytes, want at most buf.Size (%d)", got, buf.Size)
	}
}
