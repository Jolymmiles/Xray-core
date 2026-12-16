package http

import (
	"bufio"
	"context"
	"errors"
	"io"
	n "net"
	stdhttp "net/http"
	"strings"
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
	// The pending read's batch reaches the tunnel: a wrapper abandoned
	// before the copy took it would have dropped it.
	upload := make([]byte, len("request"))
	if _, err := io.ReadFull(br, upload); err != nil || string(upload) != "request" {
		t.Fatalf("the tunnel got %q (%v), want the pending upload", upload, err)
	}
	select {
	case err := <-result:
		// The read that returned the batch failed, and the request ends
		// with that error once the batch is out.
		if err == nil || !strings.Contains(err.Error(), "terminal input failure") {
			t.Fatalf("Process() = %v, want the pending read's error", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("no result")
	}
}

// Process may return while the request copy still waits on the read the
// timeout left pending: here the download fails first. The copy keeps the
// wrapper, Process does not wait for the pending read, and the copy settles
// it when the read ends; -race reports a wrapper both sides touch.
func TestClientProcessReturnsBeforeTheCopyThatOwnsTheWrapper(t *testing.T) {
	dest := net.TCPDestination(net.LocalHostIP, 80)
	ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 3*time.Second)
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
	if err != nil {
		close(src.gate)
		t.Fatal(err)
	}
	req.Body.Close()
	// A download byte the link refuses ends Process while the upload's
	// first read is still pending.
	if _, err := io.WriteString(b, "HTTP/1.1 200 OK\r\n\r\nX"); err != nil {
		close(src.gate)
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "download stopped") {
			t.Errorf("Process() = %v, want the refused download", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Process waited for the pending upload read")
	}
	close(src.gate) // the pending read ends after Process returned
	_, _ = io.Copy(io.Discard, br)
}
