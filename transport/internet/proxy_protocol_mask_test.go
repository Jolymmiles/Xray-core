package internet_test

import (
	"context"
	"io"
	stdnet "net"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/reality"
	corenet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/fragment"
	"github.com/xtls/xray-core/transport/internet/finalmask/proxyprotocol"
)

// The server side of the "proxy-protocol" TCP mask accepts PROXY headers as
// sockopt acceptProxyProtocol does (docs/FORK.md): the connection it returns,
// also under another mask, reports the header's source as its accepted peer
// and half-closes the socket, which REALITY needs to answer a failed probe as
// its cover target does. Upstream's mask returns a bare proxyproto.Conn, which
// has neither.
func TestProxyProtocolMaskKeepsProvenanceAndHalfClose(t *testing.T) {
	// In finalmask.tcp JSON order the last entry is outermost on the wire
	// (NewFinalMask reverses the list): PROXY first, then fragment.
	masks := []internet.TCPMask{&fragment.Config{}, &proxyprotocol.Config{Version: 1}}
	listener, err := internet.NewFinalMask(masks, nil, nil).ListenTCP(context.Background(), &stdnet.TCPAddr{IP: stdnet.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	// The kernel completes the connection before Accept, so the client
	// dials and writes first; every wait below has a deadline.
	client, err := stdnet.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "PROXY TCP4 198.51.100.7 203.0.113.1 12345 443\r\nx"); err != nil {
		t.Fatal(err)
	}

	type acceptResult struct {
		conn stdnet.Conn
		err  error
	}
	// The handoff is unbuffered: a connection accepted after the test gave
	// up is closed by the goroutine that accepted it.
	acceptDone := make(chan acceptResult)
	gaveUp := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		select {
		case acceptDone <- acceptResult{conn, err}:
		case <-gaveUp:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	var conn stdnet.Conn
	select {
	case result := <-acceptDone:
		if result.err != nil {
			t.Fatal(result.err)
		}
		conn = result.conn
	case <-time.After(5 * time.Second):
		close(gaveUp)
		_ = listener.Close()
		t.Fatal("the listener accepted no connection")
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != nil || buf[0] != 'x' {
		t.Fatalf("read after PROXY header = %q, err=%v", buf[0], err)
	}

	accepted, ok := corenet.AcceptedProxyPeer(conn)
	if !ok || accepted != netip.MustParseAddr("198.51.100.7") {
		t.Errorf("AcceptedProxyPeer = (%v, %v), want (198.51.100.7, true)", accepted, ok)
	}

	cw, ok := conn.(reality.CloseWriteConn)
	if !ok {
		t.Fatalf("%T does not implement reality.CloseWriteConn", conn)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Errorf("CloseWrite() error = %v", err)
	}
	eofCh := make(chan error, 1)
	go func() {
		var b [8]byte
		_, rerr := client.Read(b[:])
		eofCh <- rerr
	}()
	select {
	case rerr := <-eofCh:
		if rerr != io.EOF {
			t.Errorf("peer read after CloseWrite = %v, want io.EOF", rerr)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("CloseWrite behind the proxy-protocol and fragment masks sent no FIN")
	}
}

// Behind two proxies a connection carries two PROXY headers, the outer proxy's
// first. RemoteAddr and AcceptedProxyPeer both name the source of the innermost
// header that has one, whether sockopt acceptProxyProtocol or another mask reads
// the outer header: the inbound counts the user's addresses by the one and
// routes by the other.
func TestInnermostProxyHeaderNamesThePeer(t *testing.T) {
	mask := func() internet.TCPMask { return &proxyprotocol.Config{} }
	const outer = "PROXY TCP4 198.51.100.1 203.0.113.1 10001 443\r\n"
	for _, stack := range []struct {
		name string
		fm   internet.FinalMask
	}{
		{"sockopt and mask", internet.NewFinalMask([]internet.TCPMask{mask()}, nil, &internet.SocketConfig{AcceptProxyProtocol: true})},
		{"two masks", internet.NewFinalMask([]internet.TCPMask{mask(), mask()}, nil, nil)},
		{"sockopt and mask with one between", internet.NewFinalMask([]internet.TCPMask{mask(), &fragment.Config{}}, nil, &internet.SocketConfig{AcceptProxyProtocol: true})},
		{"two masks with one between", internet.NewFinalMask([]internet.TCPMask{mask(), &fragment.Config{}, mask()}, nil, nil)},
	} {
		for _, tc := range []struct{ name, inner, want string }{
			{"proxied", "PROXY TCP4 198.51.100.2 203.0.113.1 10002 443\r\n", "198.51.100.2"},
			{"without a source", "PROXY UNKNOWN\r\n", "198.51.100.1"},
		} {
			t.Run(stack.name+"/"+tc.name, func(t *testing.T) {
				listener, err := stack.fm.ListenTCP(context.Background(), &stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				client, err := stdnet.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				if _, err := io.WriteString(client, outer+tc.inner+"x"); err != nil {
					t.Fatal(err)
				}
				conn, err := listener.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				if remote := conn.RemoteAddr().(*stdnet.TCPAddr).IP.String(); remote != tc.want {
					t.Errorf("RemoteAddr = %s, want %s", remote, tc.want)
				}
				if accepted, _ := corenet.AcceptedProxyPeer(conn); accepted.String() != tc.want {
					t.Errorf("AcceptedProxyPeer = %s, want %s", accepted, tc.want)
				}
			})
		}
	}
}
