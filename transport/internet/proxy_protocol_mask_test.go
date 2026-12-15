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
	"github.com/xtls/xray-core/transport/internet/finalmask"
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
	base, err := internet.ListenSystemCapturingPhysicalPeer(context.Background(), &stdnet.TCPAddr{
		IP: stdnet.ParseIP("127.0.0.1"),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	listen := func(context.Context, stdnet.Addr) (stdnet.Listener, error) { return base, nil }
	// In finalmask.tcp JSON order the last entry is outermost on the wire
	// (NewFinalMask reverses the list): PROXY first, then fragment.
	masks := []finalmask.TCPMask{&fragment.Config{}, &proxyprotocol.Config{Version: 1}}
	listener, err := finalmask.NewFinalMask(masks, nil, nil, listen, nil, nil).Listen(context.Background(), base.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	clientDone := make(chan stdnet.Conn, 1)
	go func() {
		conn, err := stdnet.Dial("tcp", listener.Addr().String())
		if err == nil {
			if _, werr := io.WriteString(conn, "PROXY TCP4 198.51.100.7 203.0.113.1 12345 443\r\nx"); werr != nil {
				_ = conn.Close()
				conn = nil
			}
		}
		clientDone <- conn
	}()

	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	client := <-clientDone
	if client == nil {
		t.Fatal("client failed to connect")
	}
	defer func() { _ = client.Close() }()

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
