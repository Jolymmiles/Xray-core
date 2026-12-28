package hysteria

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	featurepolicy "github.com/xtls/xray-core/app/policy"
	policyapp "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

var (
	hysteriaServerLinkSink *buf.Link
	hysteriaPolicySink     featurepolicy.Session
	hysteriaUserSink       *protocol.MemoryUser
)

// BenchmarkServerUDPIOSetup measures the per-session link the server hands to
// the dispatcher. It is allocated per session because the link outlives
// Server.Process; see server_link_lifetime_test.go.
func BenchmarkServerUDPIOSetup(b *testing.B) {
	source := bytes.NewReader(nil)
	b.ReportAllocs()
	for b.Loop() {
		hysteriaServerLinkSink = &buf.Link{
			Reader: &UDPReader{reader: source},
			Writer: &UDPWriter{writer: io.Discard, addr: "example.com:443"},
		}
	}
}

func BenchmarkAnonymousServerUser(b *testing.B) {
	b.Run("per-connection", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			hysteriaUserSink = new(protocol.MemoryUser)
		}
	})
	b.Run("shared-immutable", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			hysteriaUserSink = anonymousHysteriaUser
		}
	})
}

func TestServerPolicyCachePreservesNonzeroLevels(t *testing.T) {
	manager, err := policyapp.New(context.Background(), &policyapp.Config{})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{policyManager: manager, sessionPolicy: manager.ForLevel(0)}
	if got, want := server.policyForLevel(0), manager.ForLevel(0); got != want {
		t.Fatalf("level 0 policy = %+v, want %+v", got, want)
	}
	if got, want := server.policyForLevel(7), manager.ForLevel(7); got != want {
		t.Fatalf("level 7 policy = %+v, want %+v", got, want)
	}
}

func BenchmarkServerPolicyForLevelZero(b *testing.B) {
	manager, err := policyapp.New(context.Background(), &policyapp.Config{})
	if err != nil {
		b.Fatal(err)
	}
	server := &Server{policyManager: manager, sessionPolicy: manager.ForLevel(0)}
	b.Run("manager", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			hysteriaPolicySink = manager.ForLevel(0)
		}
	})
	b.Run("cached", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			hysteriaPolicySink = server.policyForLevel(0)
		}
	})
}

func BenchmarkServerTCPIOSetup(b *testing.B) {
	readerSource := new(uploadConn)
	b.ReportAllocs()
	for b.Loop() {
		if err := writeTCPResponseOK(io.Discard); err != nil {
			b.Fatal(err)
		}
		hysteriaServerLinkSink = &buf.Link{Reader: newServerStreamReader(readerSource, readerSource), Writer: &serverStreamWriter{writer: buf.NewWriter(io.Discard)}}
	}
}

// repeatedConn is a stream that has the same upload for every wait.
type repeatedConn struct {
	stdnet.Conn
	upload, left []byte
}

func (c *repeatedConn) Peek(p []byte) (int, error) {
	c.left = c.upload
	return copy(p, c.left), nil
}

func (c *repeatedConn) Read(p []byte) (int, error) {
	if len(c.left) == 0 {
		c.left = c.upload
	}
	n := copy(p, c.left)
	c.left = c.left[n:]
	return n, nil
}

// quicConn is the end of a QUIC stream that receives.
type quicConn struct {
	stdnet.Conn
	stream *quic.Stream
}

func (c quicConn) Peek(p []byte) (int, error) { return c.stream.Peek(p) }
func (c quicConn) Read(p []byte) (int, error) { return c.stream.Read(p) }

// newQUICUpload returns a stream over loopback whose other end sends all the
// time.
func newQUICUpload(b *testing.B) quicConn {
	b.Helper()
	certificate, _ := cert.MustGenerate(nil, cert.CommonName("localhost"))
	pair, err := gotls.X509KeyPair(certificate.ToPEM())
	if err != nil {
		b.Fatal(err)
	}
	config := &quic.Config{InitialStreamReceiveWindow: 8 << 20, MaxStreamReceiveWindow: 8 << 20, InitialConnectionReceiveWindow: 20 << 20, MaxConnectionReceiveWindow: 20 << 20}
	listener, err := quic.ListenAddr("127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"upload"}}, config)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { listener.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := quic.DialAddr(ctx, listener.Addr().String(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"upload"}}, config)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { client.CloseWithError(0, "") })
	sender, err := client.OpenStreamSync(ctx)
	if err != nil {
		b.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for block := make([]byte, 64<<10); ; {
			if _, err := sender.Write(block); err != nil {
				return
			}
		}
	}()
	b.Cleanup(func() { // before the one above
		client.CloseWithError(0, "")
		<-stopped
	})
	server, err := listener.Accept(ctx)
	if err != nil {
		b.Fatal(err)
	}
	stream, err := server.AcceptStream(ctx)
	if err != nil {
		b.Fatal(err)
	}
	if err := stream.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
		b.Fatal(err)
	}
	return quicConn{stream: stream}
}

// BenchmarkServerStreamReaderRead takes an upload that has come already from
// memory, and 32 KiB of one that keeps coming from a QUIC stream. "buffers" is
// the reader the server had before, one buffer a read.
func BenchmarkServerStreamReaderRead(b *testing.B) {
	type peekConn interface {
		stdnet.Conn
		peeker
	}
	read := func(b *testing.B, r buf.Reader, size int) {
		b.SetBytes(int64(size))
		b.ReportAllocs()
		left := 0
		for b.Loop() {
			for left += size; left > 0; {
				mb, err := r.ReadMultiBuffer()
				if err != nil {
					b.Fatal(err)
				}
				left -= int(mb.Len())
				buf.ReleaseMulti(mb)
			}
		}
	}
	for _, reader := range []struct {
		name string
		make func(peekConn) buf.Reader
	}{
		{"buffers", func(c peekConn) buf.Reader { return buf.NewReader(c) }},
		{"blocks", func(c peekConn) buf.Reader { return newServerStreamReader(c, c) }},
	} {
		for _, size := range []int{100, buf.Size, 32 << 10} {
			b.Run(fmt.Sprintf("%s/memory/%d", reader.name, size), func(b *testing.B) {
				read(b, reader.make(&repeatedConn{upload: make([]byte, size)}), size)
			})
		}
		b.Run(reader.name+"/quic", func(b *testing.B) {
			read(b, reader.make(newQUICUpload(b)), 32<<10)
		})
	}
}
