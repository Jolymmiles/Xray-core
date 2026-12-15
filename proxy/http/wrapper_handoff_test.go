package http

import (
	"bufio"
	"context"
	"errors"
	"io"
	n "net"
	stdhttp "net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

type handoffConn struct{ n.Conn }

func (c handoffConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return c.Conn.Write(p)
}

type rejectingDownload struct{}

func (rejectingDownload) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return errors.New("download stopped")
}

// After the request is handed to its copy, only the copy abandons the
// timeout wrapper, also when Process returns first (docs/FORK.md): Process
// abandoned it on return while the copy still read through it, a race that
// -race reports.
func TestClientHandsTheTimeoutWrapperToItsCopy(t *testing.T) {
	dest := net.TCPDestination(net.LocalHostIP, 80)
	ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 1500*time.Millisecond)
	defer cancel()
	c := &Client{server: protocol.NewServerSpec(dest, nil), policyManager: &policy.Instance{}}
	a, b := n.Pipe()
	defer a.Close()
	defer b.Close()
	if err := b.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	src := &firstReadSource{gate: make(chan struct{}), b: buf.New()}
	if _, err := src.b.WriteString("request"); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- c.Process(ctx, &buf.Link{Reader: src, Writer: rejectingDownload{}}, connDialer{handoffConn{a}})
	}()
	br := bufio.NewReader(b)
	req, err := stdhttp.ReadRequest(br)
	close(src.gate) // CONNECT was sent, the first read timed out
	if err != nil {
		t.Fatal(err)
	}
	req.Body.Close()
	if _, err := io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		t.Log(err)
	case <-time.After(4 * time.Second):
		t.Fatal("no result")
	}
}
