package grpc

import (
	"context"
	"errors"
	"io"
	stdnet "net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// The gRPC dialer completes the uTLS handshake itself, within the dial's time
// limit, and reports its failure as a dial error. Left to the first write, the
// same failure would surface while writing the client preface.
func TestDialCompletesUTLSHandshake(t *testing.T) {
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The peer is no TLS server: it answers the ClientHello in plain HTTP.
	// Every accepted connection is closed by its handler, and the test ends
	// only after the accept loop and all handlers have returned.
	var handlers sync.WaitGroup
	acceptDone := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		<-acceptDone
		handlers.Wait()
	})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := conn.Read(make([]byte, 512)); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			}()
		}
	}()

	dest := net.TCPDestination(net.LocalHostIP, net.Port(listener.Addr().(*stdnet.TCPAddr).Port))
	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "grpc",
		ProtocolSettings: &Config{ServiceName: "not-tls"},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{ServerName: "localhost", Fingerprint: "chrome"},
	}
	d, err := NewDialer(context.Background(), streamSettings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.(io.Closer).Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = d.Dial(ctx, dest)
	if err == nil {
		t.Fatal("dial through a peer that does not speak TLS succeeded")
	}
	if !strings.Contains(err.Error(), "failed to dial gRPC") || !strings.Contains(err.Error(), "first record does not look like a TLS handshake") {
		t.Fatalf("the TLS failure was not reported by the dialer: %v", err)
	}
}

// A caller that gives up gets its answer at once and ends the connection it
// waited for, also when the peer never answers the TLS handshake.
func TestDialEndsWithItsCaller(t *testing.T) {
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	hello, closed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(closed)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.ReadFull(conn, make([]byte, 1))
		close(hello)
		_, _ = io.Copy(io.Discard, conn)
	}()
	d, err := NewDialer(context.Background(), &internet.MemoryStreamConfig{
		ProtocolName:     "grpc",
		ProtocolSettings: &Config{ServiceName: "silent"},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{ServerName: "localhost", Fingerprint: "chrome"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.(io.Closer).Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := d.Dial(ctx, net.TCPDestination(net.LocalHostIP, net.Port(listener.Addr().(*stdnet.TCPAddr).Port)))
		result <- err
	}()
	wait := time.After(5 * time.Second)
	select {
	case <-hello:
	case <-wait:
		t.Fatal("no ClientHello came")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the dial ended with %v", err)
		}
	case <-wait:
		t.Fatal("the dial goes on without its caller")
	}
	select {
	case <-closed:
	case <-wait:
		t.Fatal("the connection stays open without its caller")
	}
}
