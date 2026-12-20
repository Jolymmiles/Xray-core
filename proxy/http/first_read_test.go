package http

import (
	"bufio"
	"context"
	"fmt"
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

type firstReadSource struct {
	gate  chan struct{}
	b     *buf.Buffer
	reads int
}

func (r *firstReadSource) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.reads++
	if r.reads > 1 {
		return nil, io.EOF
	}
	if r.gate != nil {
		<-r.gate
	}
	return buf.MultiBuffer{r.b}, fmt.Errorf("terminal input failure")
}

// The first read's outcome reaches the request (docs/FORK.md): a read that
// fails after returning data sends the data and returns the error instead of
// reading again, and a read that the timeout leaves pending is released when
// the request fails before its copy starts.
func TestClientSettlesItsFirstRead(t *testing.T) {
	for _, which := range []string{"pending", "error"} {
		t.Run(which, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dest := net.TCPDestination(net.LocalHostIP, 80)
				ctx, cancel := context.WithTimeout(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: dest}}), 5*time.Second)
				defer cancel()
				client := &Client{server: protocol.NewServerSpec(dest, nil), policyManager: &policy.Instance{}}
				a, b := n.Pipe()
				defer a.Close()
				defer b.Close()
				if err := b.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				r := &firstReadSource{b: buf.New()}
				defer r.b.Release()
				if _, err := r.b.WriteString("last"); err != nil {
					t.Fatal(err)
				}
				if which == "pending" {
					r.gate = make(chan struct{})
					client.header = []*Header{{Key: "X-Test", Value: "{{"}}
				}
				done := make(chan error, 1)
				client.parent = &proxyman.Handler{Transport: connDialer{a}}
				go func() { done <- client.Process(ctx, &buf.Link{Reader: r, Writer: buf.Discard}) }()
				if which == "error" {
					br := bufio.NewReader(b)
					req, err := stdhttp.ReadRequest(br)
					if err != nil {
						t.Fatal(err)
					}
					req.Body.Close()
					if _, err := io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
						t.Fatal(err)
					}
					var payload [4]byte
					if _, err := io.ReadFull(br, payload[:]); err != nil || string(payload[:]) != "last" {
						t.Fatal(payload, err)
					}
					b.Close()
				}
				select {
				case err := <-done:
					if which == "pending" {
						close(r.gate)
						synctest.Wait()
						if err == nil || r.b.Cap() != 0 {
							t.Errorf("returned=%v pending buffer capacity=%d", err, r.b.Cap())
						}
					} else if err == nil || !strings.Contains(err.Error(), "terminal input failure") || r.reads != 1 {
						t.Errorf("result=%v reads=%d", err, r.reads)
					}
				case <-ctx.Done():
					if r.gate != nil {
						close(r.gate)
					}
					t.Fatal(ctx.Err())
				}
			})
		})
	}
}
