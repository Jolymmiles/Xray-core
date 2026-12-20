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
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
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
		c.parent = &proxyman.Handler{Transport: connDialer{handoffConn{a}}}
		result <- c.Process(ctx, &buf.Link{Reader: src, Writer: rejectingDownload{}})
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
// timeout left pending: here the download fails first. Process does not wait
// for the pending read, and the read still has an owner after Process
// returned: when it ends, its batch goes back to the pool (docs/FORK.md). A
// request copy that never took the wrapper left the batch to no one; -race
// reports a wrapper both sides touch.
func TestClientProcessReturnsBeforeTheCopyThatOwnsTheWrapper(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dest := net.TCPDestination(net.LocalHostIP, 80)
		ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 3*time.Second)
		defer cancel()
		c := &Client{server: protocol.NewServerSpec(dest, nil), policyManager: &policy.Instance{}}
		a, b := n.Pipe()
		defer a.Close()
		defer b.Close()
		src := &firstReadSource{gate: make(chan struct{}), b: buf.New()}
		if _, err := src.b.WriteString("request"); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			c.parent = &proxyman.Handler{Transport: connDialer{handoffConn{a}}}
			result <- c.Process(ctx, &buf.Link{Reader: src, Writer: rejectingDownload{}})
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
		go func() { _, _ = io.Copy(io.Discard, br) }()
		select {
		case err := <-result:
			if err == nil || !strings.Contains(err.Error(), "download stopped") {
				t.Errorf("Process() = %v, want the refused download", err)
			}
		case <-ctx.Done():
			close(src.gate)
			t.Fatal("Process waited for the pending upload read")
		}
		close(src.gate) // the pending read ends after Process returned
		synctest.Wait()
		if src.b.Cap() != 0 {
			t.Fatalf("the late upload batch keeps %d bytes of capacity after Process returned, want it settled by its owner", src.b.Cap())
		}
	})
}
