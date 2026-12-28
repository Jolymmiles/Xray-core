package hysteria

import (
	"context"
	gotls "crypto/tls"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

func TestHTTP1DialerAsksOnceForHTTP2(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil)
	pair, err := gotls.X509KeyPair(certificate.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		protocols []string
		conns     int32 // after two dials
		err       error
	}{
		"none":     {nil, 3, nil},
		"HTTP/1.1": {[]string{"h2", "http/1.1"}, 2, nil},
		"HTTP/2":   {[]string{"h2"}, 2, ErrHTTP2Only},
		"others":   {[]string{"a"}, 1, ErrHTTP2Only},
	} {
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						conn.SetDeadline(time.Now().Add(5 * time.Second))
						tlsConn := gotls.Server(conn, &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: c.protocols})
						tlsConn.Read(make([]byte, 1)) // until the client is done
					}()
				}
			}()
			var conns atomic.Int32
			dialer := &HTTP1Dialer{Config: &gotls.Config{InsecureSkipVerify: true}, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conns.Add(1)
				return new(net.Dialer).DialContext(ctx, network, addr)
			}}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for range 2 {
				conn, err := dialer.DialContext(ctx, "tcp", listener.Addr().String())
				if !errors.Is(err, c.err) {
					t.Fatalf("got the error %v, want %v", err, c.err)
				}
				if err == nil {
					conn.Close()
				}
			}
			if got := conns.Load(); got != c.conns {
				t.Errorf("the site got %d connections, want %d", got, c.conns)
			}
		})
	}
}

// The time limit covers a site that takes the connection and says nothing.
func TestHTTP1DialerGivesUpASilentSite(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	dialer := &HTTP1Dialer{Config: &gotls.Config{InsecureSkipVerify: true}, Dial: new(net.Dialer).DialContext}
	result := make(chan error, 1)
	go func() {
		_, err := dialer.DialContext(ctx, "tcp", listener.Addr().String())
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waits for the handshake")
	}
}
