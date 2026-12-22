package internet_test

import (
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/filter"
	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
	"github.com/xtls/xray-core/transport/internet/finalmask/proxyprotocol"
)

func allowSources(t *testing.T, sources ...string) *filter.Config {
	t.Helper()
	rules, err := geodata.ParseIPRules(sources)
	if err != nil {
		t.Fatal(err)
	}
	return &filter.Config{AllowedSourceIps: rules}
}

// acceptFrom listens on loopback behind fm and returns the address with the
// connections that an accept loop, as the transports run it, gets.
func acceptFrom(t *testing.T, fm internet.FinalMask) (string, <-chan stdnet.Conn) {
	t.Helper()
	listener, err := fm.ListenTCP(context.Background(), &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan stdnet.Conn, 8)
	go func() {
		defer close(accepted)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	return listener.Addr().String(), accepted
}

// dialAndSend connects to addr and sends each part in a segment of its own.
func dialAndSend(t *testing.T, addr string, parts ...string) *stdnet.TCPConn {
	t.Helper()
	conn, err := stdnet.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	for _, part := range parts {
		if _, err := io.WriteString(conn, part); err != nil {
			t.Fatal(err)
		}
	}
	return conn.(*stdnet.TCPConn)
}

func nextAccepted(t *testing.T, accepted <-chan stdnet.Conn) stdnet.Conn {
	t.Helper()
	select {
	case conn, ok := <-accepted:
		if !ok {
			t.Fatal("the listener stopped")
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		return conn
	case <-time.After(5 * time.Second): // half of the PROXY header's timeout
		t.Fatal("the listener accepted no connection")
		return nil
	}
}

// proxiedFilters are the ways to put a filter above a PROXY header. In
// finalmask.tcp order the last entry is outermost on the wire.
func proxiedFilters(rules *filter.Config) map[string]internet.FinalMask {
	header := &proxyprotocol.Config{}
	return map[string]internet.FinalMask{
		"sockopt":          internet.NewFinalMask([]internet.TCPMask{rules}, nil, &internet.SocketConfig{AcceptProxyProtocol: true}),
		"mask":             internet.NewFinalMask([]internet.TCPMask{rules, header}, nil, nil),
		"below other mask": internet.NewFinalMask([]internet.TCPMask{rules, &fragment.Config{}, header}, nil, nil),
	}
}

// The filter above a PROXY header judges the address that the header names, so
// it has to wait for the header. It waited in the accept loop: one connection
// that sent nothing held up every other for 10 s.
func TestFilterAboveProxyHeaderServesPastASilentConnection(t *testing.T) {
	v2, err := proxyproto.HeaderProxyFromAddrs(2,
		&stdnet.TCPAddr{IP: stdnet.IPv4(198, 51, 100, 7), Port: 1234},
		&stdnet.TCPAddr{IP: stdnet.IPv4(203, 0, 113, 1), Port: 443}).Format()
	if err != nil {
		t.Fatal(err)
	}
	for name, fm := range proxiedFilters(allowSources(t, "198.51.100.0/24")) {
		t.Run(name, func(t *testing.T) {
			addr, accepted := acceptFrom(t, fm)
			dialAndSend(t, addr) // silent
			for _, parts := range [][]string{
				{"PROXY TCP4 198.51.100.7 203.0.113.1 1234 443\r\nhello"},
				// Version 1 has to arrive at once (go-proxyproto).
				{string(v2[:1]), string(v2[1:20]), string(v2[20:]) + "he", "llo"},
			} {
				dialAndSend(t, addr, parts...)
				conn := nextAccepted(t, accepted)
				payload := make([]byte, len("hello"))
				if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "hello" {
					t.Fatalf("read %q after the header, %v", payload, err)
				}
				if remote := conn.RemoteAddr().String(); remote != "198.51.100.7:1234" {
					t.Fatalf("RemoteAddr = %s", remote)
				}
			}
		})
	}
}

// A connection whose PROXY header is malformed or missing has no known source.
// The filter took the address of the socket for it, the reverse proxy's, which
// an allowlist may hold. A valid header without a source does stand for the
// socket's address.
func TestFilterAboveProxyHeaderJudgesTheHeader(t *testing.T) {
	local, err := proxyproto.HeaderProxyFromAddrs(2, nil, nil).Format()
	if err != nil {
		t.Fatal(err)
	}
	for name, fm := range proxiedFilters(allowSources(t, "127.0.0.0/8", "198.51.100.0/24")) {
		t.Run(name, func(t *testing.T) {
			addr, accepted := acceptFrom(t, fm)
			for _, refused := range []string{
				"",
				"NOT-A-PROXY-HEADER\r\n",
				"PROXY TCP4 198.51.100.7 203.0.113.1 1234\r\n",
				"PROXY TCP4 192.0.2.1 203.0.113.1 1234 443\r\n",
			} {
				client := dialAndSend(t, addr, refused)
				_ = client.CloseWrite()
				if n, _ := io.Copy(io.Discard, client); n != 0 {
					t.Errorf("the server answered %q with %d bytes", refused, n)
				}
				select {
				case conn := <-accepted:
					t.Errorf("a connection that sent %q passed as %v", refused, conn.RemoteAddr())
				default:
				}
			}
			for _, header := range []string{"PROXY UNKNOWN\r\n", string(local)} {
				client := dialAndSend(t, addr, header)
				if got, want := nextAccepted(t, accepted).RemoteAddr().String(), client.LocalAddr().String(); got != want {
					t.Errorf("RemoteAddr after the header %q = %s, want the socket's %s", header, got, want)
				}
			}
		})
	}
}

// A PROXY header above the filter changes nothing for it: the filter judges
// the socket's address and waits for no byte.
func TestFilterBelowProxyHeaderJudgesTheSocket(t *testing.T) {
	addr, accepted := acceptFrom(t, internet.NewFinalMask([]internet.TCPMask{&proxyprotocol.Config{}, allowSources(t, "127.0.0.0/8")}, nil, nil))
	client := dialAndSend(t, addr)
	conn := nextAccepted(t, accepted)
	if _, err := io.WriteString(client, "PROXY TCP4 192.0.2.1 203.0.113.1 1234 443\r\n"); err != nil {
		t.Fatal(err)
	}
	if remote := conn.RemoteAddr().String(); remote != "192.0.2.1:1234" {
		t.Fatalf("RemoteAddr = %s, want the header's source", remote)
	}
}
