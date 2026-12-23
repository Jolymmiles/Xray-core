package buf_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	statsapp "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	. "github.com/xtls/xray-core/common/buf"
	X "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	transportstat "github.com/xtls/xray-core/transport/internet/stat"
)

type benchmarkStreamConn struct{}

func (*benchmarkStreamConn) Read([]byte) (int, error)          { return 0, io.EOF }
func (*benchmarkStreamConn) Write(payload []byte) (int, error) { return len(payload), nil }
func (*benchmarkStreamConn) Close() error                      { return nil }
func (*benchmarkStreamConn) LocalAddr() net.Addr               { return nil }
func (*benchmarkStreamConn) RemoteAddr() net.Addr              { return nil }
func (*benchmarkStreamConn) SetDeadline(time.Time) error       { return nil }
func (*benchmarkStreamConn) SetReadDeadline(time.Time) error   { return nil }
func (*benchmarkStreamConn) SetWriteDeadline(time.Time) error  { return nil }

var writerBenchmarkSink Writer

func TestManagedUDPIPv4Metadata(t *testing.T) {
	buffer := New()
	defer buffer.Release()
	if _, _, ok := buffer.ManagedUDPIPv4(); ok {
		t.Fatal("fresh buffer reported managed IPv4 metadata")
	}
	wantIP := [4]byte{192, 0, 2, 1}
	wantPort := X.Port(5353)
	buffer.SetManagedUDPIPv4(wantIP, wantPort)
	gotIP, gotPort, ok := buffer.ManagedUDPIPv4()
	if !ok || gotIP != wantIP || gotPort != wantPort {
		t.Fatalf("managed IPv4 = %v:%d, ok=%v", gotIP, gotPort, ok)
	}
	buffer.SetManagedUDPDestination(X.UDPDestination(X.DomainAddress("example.com"), 53))
	if _, _, ok := buffer.ManagedUDPIPv4(); ok {
		t.Fatal("domain destination retained managed IPv4 metadata")
	}
	buffer.SetManagedUDPDomain("managed.example", 5353)
	if buffer.UDP == nil || buffer.UDP.Address.Domain() != "managed.example" || buffer.UDP.Port != 5353 {
		t.Fatalf("managed domain destination = %v", buffer.UDP)
	}
	if domain, port, ok := buffer.ManagedUDPDomain(); !ok || domain != "managed.example" || port != 5353 {
		t.Fatalf("managed domain metadata = %q:%d, ok=%v", domain, port, ok)
	}
}

func TestManagedUDPIPv6Metadata(t *testing.T) {
	buffer := New()
	defer buffer.Release()
	wantIP := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
	buffer.SetManagedUDPIPv6(wantIP, 443)
	if buffer.UDP == nil || buffer.UDP.Network != X.Network_UDP || buffer.UDP.Port != 443 {
		t.Fatalf("managed IPv6 destination = %v", buffer.UDP)
	}
	if !buffer.UDP.Address.Family().IsIPv6() || buffer.UDP.NetAddr() != "[2001:db8::1]:443" {
		t.Fatalf("managed IPv6 destination = %v (%v)", buffer.UDP, buffer.UDP.Address.Family())
	}
	if got := buffer.UDP.Address.IP(); !got.Equal(net.IP(wantIP[:])) {
		t.Fatalf("managed IPv6 IP = %v", got)
	}
	if ip, ok := X.AddressToNetIPAddr(buffer.UDP.Address); !ok || ip.As16() != wantIP {
		t.Fatalf("managed IPv6 netip = %v, ok=%v", ip, ok)
	}
	if udpAddr, ok := buffer.UDP.RawNetAddr().(*net.UDPAddr); !ok || !udpAddr.IP.Equal(net.IP(wantIP[:])) || udpAddr.Port != 443 {
		t.Fatalf("managed IPv6 net.Addr = %v", buffer.UDP.RawNetAddr())
	}
	if _, _, ok := buffer.ManagedUDPIPv4(); ok {
		t.Fatal("IPv6 destination reported managed IPv4 metadata")
	}
	if _, _, ok := buffer.ManagedUDPDomain(); ok {
		t.Fatal("IPv6 destination reported managed domain metadata")
	}
	buffer.SetManagedUDPIPv4([4]byte{192, 0, 2, 1}, 53)
	if buffer.UDP.NetAddr() != "192.0.2.1:53" {
		t.Fatalf("IPv4 after IPv6 = %v", buffer.UDP)
	}
}

func TestManagedUDPIPv6NormalizesIPv4Mapped(t *testing.T) {
	buffer := New()
	defer buffer.Release()
	mapped := [16]byte{10: 0xff, 11: 0xff, 12: 127, 13: 0, 14: 0, 15: 1}
	buffer.SetManagedUDPIPv6(mapped, 5353)
	if buffer.UDP == nil || !buffer.UDP.Address.Family().IsIPv4() {
		t.Fatalf("SetManagedUDPIPv6(mapped) = %v (family=%v), want IPv4", buffer.UDP, buffer.UDP.Address.Family())
	}
	if buffer.UDP.NetAddr() != "127.0.0.1:5353" {
		t.Fatalf("SetManagedUDPIPv6(mapped).NetAddr() = %q, want 127.0.0.1:5353", buffer.UDP.NetAddr())
	}
	if ip, port, ok := buffer.ManagedUDPIPv4(); !ok || ip != [4]byte{127, 0, 0, 1} || port != 5353 {
		t.Fatalf("ManagedUDPIPv4() = (%v, %d, %v), want (127.0.0.1, 5353, true)", ip, port, ok)
	}
}

func BenchmarkSetManagedUDPIPv6(b *testing.B) {
	buffer := New()
	defer buffer.Release()
	ip := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
	b.ReportAllocs()
	for b.Loop() {
		buffer.SetManagedUDPIPv6(ip, 443)
	}
}

// The inline accessors describe the slab only while the packet still points
// at it: an override that replaces b.UDP.Address, or code that replaces b.UDP,
// must not leave them returning the old address.
func TestManagedUDPAccessorsFollowReplacedDestination(t *testing.T) {
	for _, test := range []struct {
		name    string
		set     func(*Buffer)
		replace func(*Buffer)
	}{
		{name: "ipv4/address", set: func(b *Buffer) { b.SetManagedUDPIPv4([4]byte{192, 0, 2, 1}, 443) }, replace: func(b *Buffer) { b.UDP.Address = X.DomainAddress("sniffed.example") }},
		{name: "ipv4/destination", set: func(b *Buffer) { b.SetManagedUDPIPv4([4]byte{192, 0, 2, 1}, 443) }, replace: func(b *Buffer) {
			b.UDP = &X.Destination{Network: X.Network_UDP, Address: X.DomainAddress("sniffed.example"), Port: 443}
		}},
		{name: "domain/address", set: func(b *Buffer) { b.SetManagedUDPDomain("original.example", 443) }, replace: func(b *Buffer) { b.UDP.Address = X.DomainAddress("sniffed.example") }},
		{name: "domain/destination", set: func(b *Buffer) { b.SetManagedUDPDomain("original.example", 443) }, replace: func(b *Buffer) {
			b.UDP = &X.Destination{Network: X.Network_UDP, Address: X.DomainAddress("sniffed.example"), Port: 443}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			buffer := New()
			defer buffer.Release()
			test.set(buffer)
			test.replace(buffer)
			if ip, port, ok := buffer.ManagedUDPIPv4(); ok {
				t.Fatalf("ManagedUDPIPv4 = %v:%d after the destination became %v", ip, port, buffer.UDP)
			}
			if domain, port, ok := buffer.ManagedUDPDomain(); ok {
				t.Fatalf("ManagedUDPDomain = %s:%d after the destination became %v", domain, port, buffer.UDP)
			}
		})
	}
}

type releasingMultiBufferWriter struct{}

func (releasingMultiBufferWriter) WriteMultiBuffer(mb MultiBuffer) error {
	ReleaseMulti(mb)
	return nil
}

type recordingMultiBufferWriter struct {
	calls []MultiBuffer
}

func (w *recordingMultiBufferWriter) WriteMultiBuffer(mb MultiBuffer) error {
	w.calls = append(w.calls, mb)
	return nil
}

func TestWriter(t *testing.T) {
	lb := New()
	common.Must2(lb.ReadFrom(rand.Reader))

	expectedBytes := append([]byte(nil), lb.Bytes()...)

	writeBuffer := bytes.NewBuffer(make([]byte, 0, 1024*1024))

	writer := NewBufferedWriter(NewWriter(writeBuffer))
	writer.SetBuffered(false)
	common.Must(writer.WriteMultiBuffer(MultiBuffer{lb}))
	common.Must(writer.Flush())

	if r := cmp.Diff(expectedBytes, writeBuffer.Bytes()); r != "" {
		t.Error(r)
	}
}

func TestBytesWriterReadFrom(t *testing.T) {
	const size = 50000
	pReader, pWriter := pipe.New(pipe.WithSizeLimit(size))
	reader := bufio.NewReader(io.LimitReader(rand.Reader, size))
	writer := NewBufferedWriter(pWriter)
	writer.SetBuffered(false)
	nBytes, err := reader.WriteTo(writer)
	if nBytes != size {
		t.Fatal("unexpected size of bytes written: ", nBytes)
	}
	if err != nil {
		t.Fatal("expect success, but actually error: ", err.Error())
	}

	mb, err := pReader.ReadMultiBuffer()
	common.Must(err)
	if mb.Len() != size {
		t.Fatal("unexpected size read: ", mb.Len())
	}
}

func TestDiscardBytes(t *testing.T) {
	b := New()
	common.Must2(b.ReadFullFrom(rand.Reader, Size))

	nBytes, err := io.Copy(DiscardBytes, b)
	common.Must(err)
	if nBytes != Size {
		t.Error("copy size: ", nBytes)
	}
}

func TestDiscardBytesMultiBuffer(t *testing.T) {
	const size = 10240*1024 + 1
	buffer := bytes.NewBuffer(make([]byte, 0, size))
	common.Must2(buffer.ReadFrom(io.LimitReader(rand.Reader, size)))

	r := NewReader(buffer)
	nBytes, err := io.Copy(DiscardBytes, &BufferedReader{Reader: r})
	common.Must(err)
	if nBytes != size {
		t.Error("copy size: ", nBytes)
	}
}

func TestWriterInterface(t *testing.T) {
	{
		var writer interface{} = (*BufferToBytesWriter)(nil)
		switch writer.(type) {
		case Writer, io.Writer, io.ReaderFrom:
		default:
			t.Error("BufferToBytesWriter is not Writer, io.Writer or io.ReaderFrom")
		}
	}

	{
		var writer interface{} = (*BufferedWriter)(nil)
		switch writer.(type) {
		case Writer, io.Writer, io.ReaderFrom, io.ByteWriter:
		default:
			t.Error("BufferedWriter is not Writer, io.Writer, io.ReaderFrom or io.ByteWriter")
		}
	}
}

func TestNewWriterPreservesStreamCounter(t *testing.T) {
	manager, err := statsapp.NewManager(context.Background(), &statsapp.Config{})
	if err != nil {
		t.Fatal(err)
	}
	counter, err := manager.RegisterCounter("stream")
	if err != nil {
		t.Fatal(err)
	}
	connection := &transportstat.CounterConnection{
		Connection:   new(benchmarkStreamConn),
		WriteCounter: counter,
	}
	writer := NewWriter(connection)
	if err := writer.WriteMultiBuffer(MultiBuffer{FromBytes([]byte("payload"))}); err != nil {
		t.Fatal(err)
	}
	if got := counter.Value(); got != 7 {
		t.Fatalf("write counter = %d, want 7", got)
	}
}

func TestBufferedWriterFlushNextJoinsHeaderAndFirstPayload(t *testing.T) {
	underlying := new(recordingMultiBufferWriter)
	writer := NewBufferedWriter(underlying)
	if _, err := writer.Write([]byte("header")); err != nil {
		t.Fatal(err)
	}
	writer.SetFlushNext()

	payload := FromBytes([]byte("payload"))
	if err := writer.WriteMultiBuffer(MultiBuffer{payload}); err != nil {
		t.Fatal(err)
	}
	if len(underlying.calls) != 1 {
		t.Fatalf("underlying writes = %d, want 1", len(underlying.calls))
	}
	firstWrite := underlying.calls[0]
	defer ReleaseMulti(firstWrite)
	if got := firstWrite.String(); got != "headerpayload" {
		t.Fatalf("wire output = %q, want %q", got, "headerpayload")
	}
	if len(firstWrite) != 1 {
		t.Fatalf("header and first payload span %d buffers, want 1", len(firstWrite))
	}

	next := FromBytes([]byte("next"))
	if err := writer.WriteMultiBuffer(MultiBuffer{next}); err != nil {
		t.Fatal(err)
	}
	if len(underlying.calls) != 2 || len(underlying.calls[1]) != 1 || underlying.calls[1][0] != next {
		t.Fatal("writer did not remain in pass-through mode after flush-next")
	}
	ReleaseMulti(underlying.calls[1])
}

func TestBufferedWriterWithPrefixJoinsHeaderAndFirstPayload(t *testing.T) {
	underlying := new(recordingMultiBufferWriter)
	writer, err := NewBufferedWriterWithPrefix(underlying, []byte("header"))
	if err != nil {
		t.Fatal(err)
	}
	payload := FromBytes([]byte("payload"))
	if err := writer.WriteMultiBuffer(MultiBuffer{payload}); err != nil {
		t.Fatal(err)
	}
	if len(underlying.calls) != 1 || underlying.calls[0].String() != "headerpayload" {
		t.Fatalf("first write = %v, want headerpayload", underlying.calls)
	}
	if len(underlying.calls[0]) != 1 {
		t.Fatalf("header and first payload span %d buffers, want 1", len(underlying.calls[0]))
	}
	ReleaseMulti(underlying.calls[0])
}

func TestBufferedWriterWithPrefixPreservesByteWritesAndFlush(t *testing.T) {
	var output bytes.Buffer
	writer, err := NewBufferedWriterWithPrefix(&SequentialWriter{Writer: &output}, []byte("header"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "headerpayload" {
		t.Fatalf("flushed bytes = %q, want headerpayload", got)
	}
}

func TestBufferedWriterWithPrefixRejectsOversizedPrefix(t *testing.T) {
	if _, err := NewBufferedWriterWithPrefix(releasingMultiBufferWriter{}, make([]byte, Size+1)); err == nil {
		t.Fatal("oversized prefix was accepted")
	}
}

func TestPrefixWriterPreservesFirstPayloadAndPassesThrough(t *testing.T) {
	underlying := new(recordingMultiBufferWriter)
	writer, err := NewPrefixWriter(underlying, []byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	first := FromBytes([]byte("first"))
	if err := writer.WriteMultiBuffer(MultiBuffer{first}); err != nil {
		t.Fatal(err)
	}
	if len(underlying.calls) != 1 || underlying.calls[0].String() != "\x00\x00first" {
		t.Fatalf("first write = %q, want prefixed payload", underlying.calls[0].String())
	}
	if len(underlying.calls[0]) != 1 {
		t.Fatalf("prefix and first payload span %d buffers, want 1", len(underlying.calls[0]))
	}
	ReleaseMulti(underlying.calls[0])

	second := FromBytes([]byte("second"))
	if err := writer.WriteMultiBuffer(MultiBuffer{second}); err != nil {
		t.Fatal(err)
	}
	if len(underlying.calls) != 2 || len(underlying.calls[1]) != 1 || underlying.calls[1][0] != second {
		t.Fatal("writer did not enter pass-through mode")
	}
	ReleaseMulti(underlying.calls[1])
}

func TestPrefixWriterRejectsOversizedPrefix(t *testing.T) {
	if _, err := NewPrefixWriter(releasingMultiBufferWriter{}, make([]byte, 9)); err == nil {
		t.Fatal("oversized inline prefix was accepted")
	}
}

func TestPrefixWriterConcurrentWritesEmitPrefixOnce(t *testing.T) {
	var output bytes.Buffer
	writer, err := NewPrefixWriter(&BufferToBytesWriter{Writer: &output}, []byte{0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}

	const writers = 64
	var waitGroup sync.WaitGroup
	waitGroup.Add(writers)
	for value := range byte(writers) {
		go func() {
			defer waitGroup.Done()
			if err := writer.WriteMultiBuffer(MultiBuffer{FromBytes([]byte{value})}); err != nil {
				t.Errorf("write %d: %v", value, err)
			}
		}()
	}
	waitGroup.Wait()

	written := output.Bytes()
	if len(written) != writers+2 {
		t.Fatalf("written length = %d, want %d", len(written), writers+2)
	}
	if !bytes.Equal(written[:2], []byte{0xaa, 0xbb}) {
		t.Fatalf("written prefix = %x, want aabb", written[:2])
	}
	slices.Sort(written[2:])
	for value := range byte(writers) {
		if written[int(value)+2] != value {
			t.Fatalf("sorted payload byte %d = %d", value, written[int(value)+2])
		}
	}
}

var idlePrefixWriterSink *PrefixWriter

func TestIdlePrefixWriterAllocationBudget(t *testing.T) {
	underlying := releasingMultiBufferWriter{}
	allocations := testing.AllocsPerRun(100, func() {
		writer, err := NewPrefixWriter(underlying, []byte{0, 0})
		if err != nil {
			t.Fatal(err)
		}
		idlePrefixWriterSink = writer
	})
	if allocations > 1 {
		t.Fatalf("idle prefixed writer allocations = %.1f, budget is 1", allocations)
	}
}

func BenchmarkIdlePrefixWriter(b *testing.B) {
	underlying := releasingMultiBufferWriter{}
	b.ReportAllocs()
	for b.Loop() {
		writer, err := NewPrefixWriter(underlying, []byte{0, 0})
		if err != nil {
			b.Fatal(err)
		}
		idlePrefixWriterSink = writer
	}
}

func TestSequentialWriterConsumesPrefixAndPayload(t *testing.T) {
	var output bytes.Buffer
	writer, err := NewBufferedWriterWithPrefix(&SequentialWriter{Writer: &output}, []byte("header"))
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteMultiBuffer(MultiBuffer{FromBytes([]byte("payload"))}); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "headerpayload" {
		t.Fatalf("wire output = %q, want headerpayload", got)
	}
}

func BenchmarkBufferedWriterHeaderAndFirstPayload(b *testing.B) {
	underlying := releasingMultiBufferWriter{}
	header := []byte("vless-request-header")
	payload := make([]byte, 1400)
	b.SetBytes(int64(len(header) + len(payload)))
	b.ReportAllocs()

	for b.Loop() {
		writer := NewBufferedWriter(underlying)
		if _, err := writer.Write(header); err != nil {
			b.Fatal(err)
		}
		writer.SetFlushNext()
		if err := writer.WriteMultiBuffer(MultiBuffer{FromBytes(payload)}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBufferedTCPWriterHeaderAndFirstPayload(b *testing.B) {
	header := []byte("vless-response-header")
	payload := make([]byte, 1400)
	b.SetBytes(int64(len(header) + len(payload)))
	b.ReportAllocs()

	for b.Loop() {
		underlying := &BufferToBytesWriter{Writer: io.Discard}
		writer := NewBufferedWriter(underlying)
		if _, err := writer.Write(header); err != nil {
			b.Fatal(err)
		}
		writer.SetFlushNext()
		if err := writer.WriteMultiBuffer(MultiBuffer{FromBytes(payload)}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPrefixedBufferedTCPWriterHeaderAndFirstPayload(b *testing.B) {
	header := []byte("vless-response-header")
	payload := make([]byte, 1400)
	b.SetBytes(int64(len(header) + len(payload)))
	b.ReportAllocs()

	for b.Loop() {
		underlying := &BufferToBytesWriter{Writer: io.Discard}
		writer, err := NewBufferedWriterWithPrefix(underlying, header)
		if err != nil {
			b.Fatal(err)
		}
		if err := writer.WriteMultiBuffer(MultiBuffer{FromBytes(payload)}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVLESSResponsePrefixWriter(b *testing.B) {
	prefix := []byte{0, 0}
	payload := make([]byte, 1400)
	for _, inline := range []bool{false, true} {
		name := "buffered"
		if inline {
			name = "inline"
		}
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(prefix) + len(payload)))
			b.ReportAllocs()
			for b.Loop() {
				underlying := &BufferToBytesWriter{Writer: io.Discard}
				var writer Writer
				var err error
				if inline {
					writer, err = NewPrefixWriter(underlying, prefix)
				} else {
					writer, err = NewBufferedWriterWithPrefix(underlying, prefix)
				}
				if err != nil {
					b.Fatal(err)
				}
				if err := writer.WriteMultiBuffer(MultiBuffer{FromBytes(payload)}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkPrefixedBufferedSequentialWriter(b *testing.B) {
	header := []byte("vless-response-header")
	payload := make([]byte, 1400)
	b.SetBytes(int64(len(header) + len(payload)))
	b.ReportAllocs()

	for b.Loop() {
		underlying := &SequentialWriter{Writer: io.Discard}
		writer, err := NewBufferedWriterWithPrefix(underlying, header)
		if err != nil {
			b.Fatal(err)
		}
		if err := writer.WriteMultiBuffer(MultiBuffer{FromBytes(payload)}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNewStreamWriter(b *testing.B) {
	connection := new(benchmarkStreamConn)
	b.ReportAllocs()
	for b.Loop() {
		writerBenchmarkSink = NewWriter(connection)
	}
}

func TestPrefixWriterFirstPayloadSkipsNilAndEmptyBuffers(t *testing.T) {
	underlying := new(recordingMultiBufferWriter)
	writer, err := NewPrefixWriter(underlying, []byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	large := bytes.Repeat([]byte{'x'}, 3*Size+7)
	if err := writer.WriteMultiBuffer(MultiBuffer{nil, New(), FromBytes([]byte("ab")), nil, FromBytes(large)}); err != nil {
		t.Fatal(err)
	}
	if len(underlying.calls) != 1 {
		t.Fatalf("underlying writes = %d, want 1", len(underlying.calls))
	}
	written := underlying.calls[0]
	defer ReleaseMulti(written)
	want := append([]byte{0, 0, 'a', 'b'}, large...)
	if got := []byte(written.String()); !bytes.Equal(got, want) {
		t.Fatalf("written %d bytes, want %d", len(got), len(want))
	}
	for index, chunk := range written[:len(written)-1] {
		if !chunk.IsFull() {
			t.Fatalf("chunk %d holds %d bytes before the last chunk, want %d", index, chunk.Len(), Size)
		}
	}
}
